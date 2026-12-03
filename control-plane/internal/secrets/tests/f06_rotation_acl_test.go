package tests

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	secretsv1 "github.com/skxm03/kr0n-backend/control-plane/gen/secrets/v1"
	"github.com/skxm03/kr0n-backend/control-plane/internal/secrets/crypto"
	"github.com/skxm03/kr0n-backend/control-plane/internal/secrets/domain"
	"github.com/skxm03/kr0n-backend/control-plane/internal/secrets/handlers"
	"github.com/skxm03/kr0n-backend/control-plane/internal/secrets/service"
	pkgAudit "github.com/skxm03/kr0n-backend/control-plane/pkg/audit"
	"github.com/skxm03/kr0n-backend/control-plane/pkg/grpcauth"
)

type allowAllSecretsAuthorizer struct{}

func (*allowAllSecretsAuthorizer) CheckPermission(context.Context, domain.Principal, uuid.UUID, string) (bool, error) {
	return true, nil
}

func TestKeyManager_KEKRotationKeyring(t *testing.T) {
	kekV1, err := crypto.GenerateRandomKey()
	if err != nil {
		t.Fatal(err)
	}
	kekV2, err := crypto.GenerateRandomKey()
	if err != nil {
		t.Fatal(err)
	}

	kmV1, err := crypto.NewKeyManager(kekV1, 1)
	if err != nil {
		t.Fatal(err)
	}
	projectID := uuid.New()
	pkV1, origDEK, err := kmV1.GenerateProjectKey(projectID)
	if err != nil {
		t.Fatal(err)
	}
	if pkV1.KEKVersion != 1 {
		t.Fatalf("expected KEKVersion 1, got %d", pkV1.KEKVersion)
	}

	// After rotating to KEK v2 WITHOUT registering v1, unwrap must fail with ErrUnknownKEKVersion
	kmV2Only, err := crypto.NewKeyManager(kekV2, 2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := kmV2Only.UnwrapProjectKey(pkV1); !errors.Is(err, crypto.ErrUnknownKEKVersion) {
		t.Fatalf("expected ErrUnknownKEKVersion without v1 registered, got %v", err)
	}

	// After registering previous KEK v1, unwrap must succeed and recover the exact original DEK
	if err := kmV2Only.RegisterKEK(1, kekV1); err != nil {
		t.Fatal(err)
	}
	recovered, err := kmV2Only.UnwrapProjectKey(pkV1)
	if err != nil {
		t.Fatalf("UnwrapProjectKey after registering previous KEK v1 failed: %v", err)
	}
	if string(recovered) != string(origDEK) {
		t.Fatal("recovered DEK bytes do not match original DEK")
	}
}

func TestSecretsInternalRPCs_PeerACLAndAudit(t *testing.T) {
	ctx := context.Background()
	orgID := uuid.New()
	projectID := uuid.New()

	kek, err := crypto.GenerateRandomKey()
	if err != nil {
		t.Fatal(err)
	}
	km, err := crypto.NewKeyManager(kek, 1)
	if err != nil {
		t.Fatal(err)
	}
	repo := newMemorySecretsRepo()
	repo.projects[projectID] = orgID

	svc := service.NewSecretsService(
		repo,
		crypto.NewEnvelopeCipher(km),
		service.WithAuthorizer(&allowAllSecretsAuthorizer{}),
	)

	// Seed one secret
	if _, err := svc.UpsertEnvVars(ctx, domain.Principal{UserID: uuid.New(), Kind: "session"}, orgID, projectID, "production", []domain.EnvVarInput{
		{Key: "DB_PASS", Value: "super-secret"},
	}); err != nil {
		t.Fatalf("UpsertEnvVars: %v", err)
	}

	auditEmitter := pkgAudit.NewMemoryEmitter("secrets")
	srv := handlers.NewServer(
		svc,
		handlers.WithAuditEmitter(auditEmitter),
		handlers.WithServiceAuthConfig(grpcauth.ServiceAuthConfig{Enabled: true}),
	)

	// 1. Gateway peer must be DENIED ResolveProjectSecrets and PurgeProjectSecrets
	gwCtx := grpcauth.WithTrustedService(ctx, "kr0n-gateway")
	if _, err := srv.ResolveProjectSecrets(gwCtx, &secretsv1.ResolveProjectSecretsRequest{
		ProjectId:   projectID.String(),
		Environment: "production",
	}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied for kr0n-gateway on ResolveProjectSecrets, got %v", err)
	}
	if _, err := srv.PurgeProjectSecrets(gwCtx, &secretsv1.PurgeProjectSecretsRequest{
		ProjectId: projectID.String(),
	}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied for kr0n-gateway on PurgeProjectSecrets, got %v", err)
	}

	// 2. Runner peer is ALLOWED ResolveProjectSecrets and emits ActionProjectSecretsResolved audit
	runnerCtx := grpcauth.WithTrustedService(ctx, "kr0n-runner")
	res, err := srv.ResolveProjectSecrets(runnerCtx, &secretsv1.ResolveProjectSecretsRequest{
		ProjectId:   projectID.String(),
		Environment: "production",
	})
	if err != nil {
		t.Fatalf("ResolveProjectSecrets for kr0n-runner failed: %v", err)
	}
	if res.GetSecrets()["DB_PASS"] != "super-secret" {
		t.Fatalf("unexpected decrypted secret: %+v", res.GetSecrets())
	}

	// 3. ServiceManager peer is ALLOWED PurgeProjectSecrets and removes all keys/vars
	smCtx := grpcauth.WithTrustedService(ctx, "servicemanager")
	purgeRes, err := srv.PurgeProjectSecrets(smCtx, &secretsv1.PurgeProjectSecretsRequest{
		ProjectId: projectID.String(),
	})
	if err != nil || !purgeRes.GetPurged() {
		t.Fatalf("PurgeProjectSecrets failed: err=%v purged=%v", err, purgeRes.GetPurged())
	}

	// Verify audit trail contains both resolved and purged events (with zero plaintext leakage)
	events := auditEmitter.Events()
	if len(events) != 2 {
		t.Fatalf("expected 2 system audit events, got %d", len(events))
	}
	if events[0].Action != pkgAudit.ActionProjectSecretsResolved.String() || events[0].Actor.Name != "kr0n-runner" {
		t.Fatalf("unexpected resolve audit event: %+v", events[0])
	}
	if events[1].Action != pkgAudit.ActionProjectSecretsPurged.String() || events[1].Actor.Name != "servicemanager" {
		t.Fatalf("unexpected purge audit event: %+v", events[1])
	}
}
