package audit

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	auditv1 "github.com/skxm03/kr0n-backend/control-plane/gen/audit/v1"
	"github.com/skxm03/kr0n-backend/control-plane/pkg/grpcauth"
)

type stubQueryRepo struct {
	events []QueryEvent
}

func (s *stubQueryRepo) ListByOrg(_ context.Context, _ uuid.UUID, _ string, _, _ int) ([]QueryEvent, error) {
	return s.events, nil
}

func TestInternalServer_ListAuditEvents(t *testing.T) {
	orgID := uuid.New()
	actorID := uuid.New()
	ip := net.ParseIP("203.0.113.10")
	ua := "kr0n-cli/1.0"
	now := time.Now().UTC().Truncate(time.Second)

	repo := &stubQueryRepo{
		events: []QueryEvent{
			{
				ID:             uuid.New(),
				OrganizationID: &orgID,
				ActorUserID:    &actorID,
				ActorType:      "user",
				Action:         "org.created",
				ResourceType:   "organization",
				ResourceID:     orgID.String(),
				IPAddress:      &ip,
				UserAgent:      &ua,
				Metadata:       map[string]any{"slug": "acme"},
				CreatedAt:      now,
			},
		},
	}

	srv := NewInternalServer(repo, grpcauth.ServiceAuthConfig{Enabled: true})

	// Untrusted caller must be rejected
	if _, err := srv.ListAuditEvents(context.Background(), &auditv1.ListAuditEventsRequest{OrgId: orgID.String()}); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("expected Unauthenticated for untrusted caller, got %v", err)
	}

	// Trusted auth peer succeeds and maps fields cleanly
	trustedCtx := grpcauth.WithTrustedService(context.Background(), "kr0n-auth")
	resp, err := srv.ListAuditEvents(trustedCtx, &auditv1.ListAuditEventsRequest{OrgId: orgID.String(), Limit: 10})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(resp.GetEvents()) != 1 {
		t.Fatalf("expected 1 event, got %d", len(resp.GetEvents()))
	}
	ev := resp.GetEvents()[0]
	if ev.GetAction() != "org.created" || ev.GetActorUserId() != actorID.String() || ev.GetIpAddress() != "203.0.113.10" {
		t.Fatalf("unexpected event record: %+v", ev)
	}
}
