package repository

import (
	"context"
	"encoding/json"
	"fmt"
	"net"

	"github.com/google/uuid"

	auditv1 "github.com/skxm03/kr0n-backend/control-plane/gen/audit/v1"
)

// GRPCAuditRepository satisfies AuditRepository for querying audit events via the Audit
// microservice's internal mTLS gRPC API (so auth never touches the kr0n_audit database).
type GRPCAuditRepository struct {
	client auditv1.AuditInternalServiceClient
}

// NewGRPCAuditRepository creates a GRPCAuditRepository backed by AuditInternalServiceClient.
func NewGRPCAuditRepository(client auditv1.AuditInternalServiceClient) *GRPCAuditRepository {
	return &GRPCAuditRepository{client: client}
}

// Insert is a no-op because auth emits audit events asynchronously over RabbitMQ to the audit service.
func (r *GRPCAuditRepository) Insert(_ context.Context, _ AuditEvent) error {
	return nil
}

// ListByOrg queries the Audit microservice over gRPC for an organization's append-only audit events.
func (r *GRPCAuditRepository) ListByOrg(ctx context.Context, orgID uuid.UUID, action string, limit, offset int) ([]AuditEvent, error) {
	if r == nil || r.client == nil {
		return nil, fmt.Errorf("audit internal gRPC client not configured")
	}

	resp, err := r.client.ListAuditEvents(ctx, &auditv1.ListAuditEventsRequest{
		OrgId:  orgID.String(),
		Action: action,
		Limit:  int32(limit),
		Offset: int32(offset),
	})
	if err != nil {
		return nil, fmt.Errorf("list audit events via audit gRPC: %w", err)
	}

	out := make([]AuditEvent, 0, len(resp.GetEvents()))
	for _, rec := range resp.GetEvents() {
		id, _ := uuid.Parse(rec.GetId())
		org := orgID
		if parsedOrg, err := uuid.Parse(rec.GetOrgId()); err == nil {
			org = parsedOrg
		}
		ev := AuditEvent{
			ID:             id,
			OrganizationID: &org,
			ActorType:      rec.GetActorType(),
			Action:         rec.GetAction(),
			ResourceType:   rec.GetResourceType(),
			ResourceID:     rec.GetResourceId(),
		}
		if rec.GetActorUserId() != "" {
			if uid, err := uuid.Parse(rec.GetActorUserId()); err == nil {
				ev.ActorUserID = &uid
			}
		}
		if rec.GetIpAddress() != "" {
			if ip := net.ParseIP(rec.GetIpAddress()); ip != nil {
				ev.IPAddress = &ip
			}
		}
		if rec.GetUserAgent() != "" {
			ua := rec.GetUserAgent()
			ev.UserAgent = &ua
		}
		if rec.GetMetadataJson() != "" {
			_ = json.Unmarshal([]byte(rec.GetMetadataJson()), &ev.Metadata)
		}
		if rec.GetCreatedAt() != nil {
			ev.CreatedAt = rec.GetCreatedAt().AsTime()
		}
		out = append(out, ev)
	}
	return out, nil
}
