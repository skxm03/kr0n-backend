package secrets

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/grpc"

	authv1 "github.com/skxm03/kr0n-backend/control-plane/gen/auth/v1"
	secretsv1 "github.com/skxm03/kr0n-backend/control-plane/gen/secrets/v1"
	servicemanagerv1 "github.com/skxm03/kr0n-backend/control-plane/gen/servicemanager/v1"
	"github.com/skxm03/kr0n-backend/control-plane/internal/database"
	"github.com/skxm03/kr0n-backend/control-plane/internal/grpcruntime"
	"github.com/skxm03/kr0n-backend/control-plane/internal/secrets/config"
	"github.com/skxm03/kr0n-backend/control-plane/internal/secrets/crypto"
	"github.com/skxm03/kr0n-backend/control-plane/internal/secrets/handlers"
	"github.com/skxm03/kr0n-backend/control-plane/internal/secrets/repository"
	"github.com/skxm03/kr0n-backend/control-plane/internal/secrets/service"
	pkgAudit "github.com/skxm03/kr0n-backend/control-plane/pkg/audit"
	"github.com/skxm03/kr0n-backend/control-plane/pkg/authz"
	"github.com/skxm03/kr0n-backend/control-plane/pkg/grpcauth"
)

// App encapsulates the dedicated Secrets & Vault gRPC microservice dependencies and lifecycle.
type App struct {
	cfg          *config.Config
	dbPool       *pgxpool.Pool
	authConn     *grpc.ClientConn
	smConn       *grpc.ClientConn
	auditEmitter pkgAudit.Emitter
	grpcServer   *grpc.Server
}

// NewApp wires the PostgreSQL pool, Master KEK KeyManager, upstream mTLS gRPC clients (Auth & ServiceManager), audit emitter, SecretsService, and gRPC server.
func NewApp(ctx context.Context, cfg *config.Config) (*App, error) {
	dbPool, err := database.NewPostgresPool(ctx, cfg.DatabaseURL)
	if err != nil {
		return nil, err
	}

	tlsEnabled := cfg.TLSCertFile != "" && cfg.TLSKeyFile != ""
	caFile := cfg.EffectiveClientCAFile()

	authCreds, err := grpcruntime.NewDialCredentials(grpcruntime.ClientTLSConfig{
		Enabled:    tlsEnabled,
		CertFile:   cfg.TLSCertFile,
		KeyFile:    cfg.TLSKeyFile,
		CAFile:     caFile,
		ServerName: cfg.AuthGRPCServerName,
	})
	if err != nil {
		dbPool.Close()
		return nil, fmt.Errorf("build secrets auth dial creds: %w", err)
	}
	authConn, err := grpc.NewClient(cfg.AuthGRPCAddr, grpc.WithTransportCredentials(authCreds))
	if err != nil {
		dbPool.Close()
		return nil, fmt.Errorf("dial auth service (%s): %w", cfg.AuthGRPCAddr, err)
	}

	smCreds, err := grpcruntime.NewDialCredentials(grpcruntime.ClientTLSConfig{
		Enabled:    tlsEnabled,
		CertFile:   cfg.TLSCertFile,
		KeyFile:    cfg.TLSKeyFile,
		CAFile:     caFile,
		ServerName: cfg.ServiceManagerGRPCServerName,
	})
	if err != nil {
		_ = authConn.Close()
		dbPool.Close()
		return nil, fmt.Errorf("build secrets servicemanager dial creds: %w", err)
	}
	smConn, err := grpc.NewClient(cfg.ServiceManagerGRPCAddr, grpc.WithTransportCredentials(smCreds))
	if err != nil {
		_ = authConn.Close()
		dbPool.Close()
		return nil, fmt.Errorf("dial servicemanager service (%s): %w", cfg.ServiceManagerGRPCAddr, err)
	}

	auditEmitter, err := grpcruntime.InitAuditEmitter("secrets", cfg.AuditRabbitMQURL, cfg.AuditExchangeName)
	if err != nil {
		_ = smConn.Close()
		_ = authConn.Close()
		dbPool.Close()
		return nil, err
	}

	cleanup := func() {
		if auditEmitter != nil {
			_ = auditEmitter.Close()
		}
		_ = smConn.Close()
		_ = authConn.Close()
		dbPool.Close()
	}

	keyManager, err := crypto.NewKeyManagerFromPath(cfg.MasterKEKPath, cfg.MasterKEKVersion)
	if err != nil {
		cleanup()
		return nil, fmt.Errorf("load secrets master KEK (run 'make gen-kek' for local dev): %w", err)
	}
	if err := keyManager.LoadPreviousKEKs(cfg.PreviousKEKs); err != nil {
		cleanup()
		return nil, fmt.Errorf("load previous secrets master KEKs: %w", err)
	}

	secretsRepo := repository.NewPostgresSecretsRepository(dbPool)
	authorizer := authz.NewAuthClientAuthorizer(authv1.NewAuthServiceClient(authConn))
	projectVerifier := service.NewServiceManagerProjectVerifier(servicemanagerv1.NewServiceManagerInternalServiceClient(smConn))
	vaultCipher := crypto.NewEnvelopeCipher(keyManager)
	secretsSvc := service.NewSecretsService(
		secretsRepo,
		vaultCipher,
		service.WithAuthorizer(authorizer),
		service.WithProjectVerifier(projectVerifier),
	)

	transportAllowed := make([]string, 0, len(cfg.AllowedClients)+len(cfg.InternalAllowedClients)+len(cfg.PurgeAllowedClients))
	transportAllowed = append(transportAllowed, cfg.AllowedClients...)
	transportAllowed = append(transportAllowed, cfg.InternalAllowedClients...)
	transportAllowed = append(transportAllowed, cfg.PurgeAllowedClients...)

	grpcServer, _, err := grpcruntime.NewServer(grpcruntime.ServerSpec{
		ServiceName:    "secrets",
		Env:            cfg.Env,
		TLSCertFile:    cfg.TLSCertFile,
		TLSKeyFile:     cfg.TLSKeyFile,
		ClientCAFile:   caFile,
		AllowedClients: transportAllowed,
	}, func(srv *grpc.Server, serviceAuthCfg grpcauth.ServiceAuthConfig) {
		grpcHandler := handlers.NewServer(
			secretsSvc,
			handlers.WithAuditEmitter(auditEmitter),
			handlers.WithServiceAuthConfig(serviceAuthCfg),
			handlers.WithInternalAllowedClients(cfg.InternalAllowedClients),
			handlers.WithPurgeAllowedClients(cfg.PurgeAllowedClients),
		)
		secretsv1.RegisterSecretsServiceServer(srv, grpcHandler)
		secretsv1.RegisterSecretsInternalServiceServer(srv, grpcHandler)
	})
	if err != nil {
		cleanup()
		return nil, err
	}

	return &App{
		cfg:          cfg,
		dbPool:       dbPool,
		authConn:     authConn,
		smConn:       smConn,
		auditEmitter: auditEmitter,
		grpcServer:   grpcServer,
	}, nil
}

// Run starts the Secrets gRPC server and blocks until ctx is canceled.
func (a *App) Run(ctx context.Context) error {
	defer a.dbPool.Close()
	if a.smConn != nil {
		defer func() { _ = a.smConn.Close() }()
	}
	if a.authConn != nil {
		defer func() { _ = a.authConn.Close() }()
	}
	if a.auditEmitter != nil {
		defer func() { _ = a.auditEmitter.Close() }()
	}
	return grpcruntime.Serve(ctx, "secrets", a.cfg.GRPCAddr, a.grpcServer)
}
