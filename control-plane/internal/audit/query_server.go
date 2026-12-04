package audit

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	auditv1 "github.com/skxm03/kr0n-backend/control-plane/gen/audit/v1"
	"github.com/skxm03/kr0n-backend/control-plane/pkg/grpcauth"
)

// QueryEvent represents a persisted append-only audit event read from kr0n_audit.
type QueryEvent struct {
	ID             uuid.UUID
	OrganizationID *uuid.UUID
	ActorUserID    *uuid.UUID
	ActorType      string
	Action         string
	ResourceType   string
	ResourceID     string
	IPAddress      *net.IP
	UserAgent      *string
	Metadata       map[string]any
	CreatedAt      time.Time
}

// QueryRepository reads append-only audit events from the Audit service's isolated database.
type QueryRepository interface {
	ListByOrg(ctx context.Context, orgID uuid.UUID, action string, limit, offset int) ([]QueryEvent, error)
}

// PostgresQueryRepository queries `audit_events` from the `kr0n_audit` PostgreSQL database.
type PostgresQueryRepository struct {
	pool *pgxpool.Pool
}

// NewPostgresQueryRepository constructs a PostgresQueryRepository.
func NewPostgresQueryRepository(pool *pgxpool.Pool) *PostgresQueryRepository {
	return &PostgresQueryRepository{pool: pool}
}

// ListByOrg returns organization audit events ordered newest-first.
func (r *PostgresQueryRepository) ListByOrg(ctx context.Context, orgID uuid.UUID, action string, limit, offset int) ([]QueryEvent, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	if offset < 0 {
		offset = 0
	}
	trimmedAction := strings.TrimSpace(action)

	query := `
		SELECT id, organization_id, actor_user_id, actor_type, action,
		       resource_type, COALESCE(resource_id, ''), host(ip_address), user_agent, metadata, created_at
		FROM audit_events
		WHERE organization_id = $1
	`
	args := []any{orgID}
	if trimmedAction != "" {
		query += ` AND action = $2 ORDER BY created_at DESC LIMIT $3 OFFSET $4`
		args = append(args, trimmedAction, limit, offset)
	} else {
		query += ` ORDER BY created_at DESC LIMIT $2 OFFSET $3`
		args = append(args, limit, offset)
	}

	rows, err := r.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("query audit events: %w", err)
	}
	defer rows.Close()

	var events []QueryEvent
	for rows.Next() {
		var (
			ev      QueryEvent
			ipStr   *string
			metaRaw []byte
		)
		if err := rows.Scan(
			&ev.ID, &ev.OrganizationID, &ev.ActorUserID, &ev.ActorType, &ev.Action,
			&ev.ResourceType, &ev.ResourceID, &ipStr, &ev.UserAgent, &metaRaw, &ev.CreatedAt,
		); err != nil {
			return nil, fmt.Errorf("scan audit event: %w", err)
		}
		if ipStr != nil {
			if parsed := net.ParseIP(*ipStr); parsed != nil {
				ev.IPAddress = &parsed
			}
		}
		if len(metaRaw) > 0 {
			_ = json.Unmarshal(metaRaw, &ev.Metadata)
		}
		events = append(events, ev)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate audit events: %w", err)
	}
	return events, nil
}

// InternalServer implements auditv1.AuditInternalServiceServer for trusted internal callers (e.g. auth).
type InternalServer struct {
	auditv1.UnimplementedAuditInternalServiceServer
	repo        QueryRepository
	serviceAuth grpcauth.ServiceAuthConfig
}

// NewInternalServer creates a new AuditInternalService gRPC server.
func NewInternalServer(repo QueryRepository, serviceAuth grpcauth.ServiceAuthConfig) *InternalServer {
	return &InternalServer{
		repo:        repo,
		serviceAuth: serviceAuth,
	}
}

// ListAuditEvents returns append-only audit events for an organization ordered newest-first.
func (s *InternalServer) ListAuditEvents(ctx context.Context, req *auditv1.ListAuditEventsRequest) (*auditv1.ListAuditEventsResponse, error) {
	if s.serviceAuth.Enabled && !grpcauth.IsTrustedService(ctx) {
		return nil, status.Error(codes.Unauthenticated, "trusted service authentication required")
	}
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "request cannot be nil")
	}
	if s.repo == nil {
		return nil, status.Error(codes.Unimplemented, "audit query repository not configured")
	}

	orgID, err := uuid.Parse(strings.TrimSpace(req.GetOrgId()))
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, "invalid org_id")
	}

	events, err := s.repo.ListByOrg(ctx, orgID, req.GetAction(), int(req.GetLimit()), int(req.GetOffset()))
	if err != nil {
		log.Printf("internal list audit events error: %v", err)
		return nil, status.Error(codes.Internal, "internal server error")
	}

	out := make([]*auditv1.AuditEventRecord, 0, len(events))
	for _, ev := range events {
		rec := &auditv1.AuditEventRecord{
			Id:           ev.ID.String(),
			OrgId:        orgID.String(),
			ActorType:    ev.ActorType,
			Action:       ev.Action,
			ResourceType: ev.ResourceType,
			ResourceId:   ev.ResourceID,
			CreatedAt:    timestamppb.New(ev.CreatedAt),
		}
		if ev.ActorUserID != nil {
			rec.ActorUserId = ev.ActorUserID.String()
		}
		if ev.IPAddress != nil {
			rec.IpAddress = ev.IPAddress.String()
		}
		if ev.UserAgent != nil {
			rec.UserAgent = *ev.UserAgent
		}
		if len(ev.Metadata) > 0 {
			if b, err := json.Marshal(ev.Metadata); err == nil {
				rec.MetadataJson = string(b)
			}
		} else {
			rec.MetadataJson = "{}"
		}
		out = append(out, rec)
	}
	return &auditv1.ListAuditEventsResponse{Events: out}, nil
}
