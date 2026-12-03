package handlers

import (
	"context"
	"errors"
	"strconv"
	"strings"

	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	authv1 "github.com/skxm03/kr0n-backend/control-plane/gen/auth/v1"
	githubv1 "github.com/skxm03/kr0n-backend/control-plane/gen/github/v1"
	"github.com/skxm03/kr0n-backend/control-plane/internal/github/client"
	"github.com/skxm03/kr0n-backend/control-plane/internal/github/domain"
	"github.com/skxm03/kr0n-backend/control-plane/internal/github/provider"
	"github.com/skxm03/kr0n-backend/control-plane/internal/github/service"
	"github.com/skxm03/kr0n-backend/control-plane/internal/github/webhook"
	pkgAudit "github.com/skxm03/kr0n-backend/control-plane/pkg/audit"
	"github.com/skxm03/kr0n-backend/control-plane/pkg/authz"
	"github.com/skxm03/kr0n-backend/control-plane/pkg/grpcauth"
)

// Option configures Server.
type Option func(*Server)

// WithAuditEmitter configures an asynchronous RabbitMQ audit emitter for the GitHub gRPC server.
func WithAuditEmitter(emitter pkgAudit.Emitter) Option {
	return func(s *Server) {
		s.auditEmitter = emitter
	}
}

// WithServiceAuthConfig configures transport authentication policy for the GitHub gRPC server.
func WithServiceAuthConfig(cfg grpcauth.ServiceAuthConfig) Option {
	return func(s *Server) {
		s.serviceAuth = cfg
	}
}

// Server implements githubv1.GitHubServiceServer and githubv1.GitHubInternalServiceServer.
type Server struct {
	githubv1.UnimplementedGitHubServiceServer
	githubv1.UnimplementedGitHubInternalServiceServer
	svc          *service.Service
	auditEmitter pkgAudit.Emitter
	serviceAuth  grpcauth.ServiceAuthConfig
}

// NewServer constructs a new GitHubServiceServer handler instance.
func NewServer(svc *service.Service, opts ...Option) *Server {
	s := &Server{svc: svc}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	return s
}

func (s *Server) parseOrgCall(ctx context.Context, c *authv1.CallerPrincipal, rawOrgID string) (authz.Principal, uuid.UUID, error) {
	if s.svc == nil {
		return authz.Principal{}, uuid.Nil, status.Error(codes.Unimplemented, "github service not configured")
	}
	return authz.ParseOrgCall(ctx, s.serviceAuth, c, rawOrgID)
}

// StartGitHubInstallation generates a signed installation state token and GitHub App installation URL.
func (s *Server) StartGitHubInstallation(ctx context.Context, req *githubv1.StartGitHubInstallationRequest) (*githubv1.StartGitHubInstallationResponse, error) {
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "request cannot be nil")
	}
	p, orgID, err := s.parseOrgCall(ctx, req.GetCaller(), req.GetOrgId())
	if err != nil {
		return nil, err
	}
	url, state, err := s.svc.StartGitHubInstallation(ctx, p, orgID)
	if err != nil {
		return nil, mapError(err)
	}
	return &githubv1.StartGitHubInstallationResponse{
		InstallUrl: url,
		State:      state,
	}, nil
}

// CompleteGitHubInstallation verifies installation state and links the GitHub App installation.
func (s *Server) CompleteGitHubInstallation(ctx context.Context, req *githubv1.CompleteGitHubInstallationRequest) (*githubv1.CompleteGitHubInstallationResponse, error) {
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "request cannot be nil")
	}
	p, orgID, err := s.parseOrgCall(ctx, req.GetCaller(), req.GetOrgId())
	if err != nil {
		return nil, err
	}
	inst, err := s.svc.CompleteGitHubInstallation(ctx, p, orgID, req.GetInstallationId(), req.GetState())
	if err != nil {
		return nil, mapError(err)
	}

	s.emitAudit(ctx, p, orgID, pkgAudit.ActionGitHubInstallationConnected, strconv.FormatInt(inst.InstallationID, 10), map[string]any{
		"installation_id": inst.InstallationID,
		"account_login":   inst.AccountLogin,
		"account_type":    inst.AccountType,
	})

	return &githubv1.CompleteGitHubInstallationResponse{
		Installation: toProtoInstallation(inst),
	}, nil
}

// ListGitHubInstallations lists GitHub installations linked to an organization.
func (s *Server) ListGitHubInstallations(ctx context.Context, req *githubv1.ListGitHubInstallationsRequest) (*githubv1.ListGitHubInstallationsResponse, error) {
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "request cannot be nil")
	}
	p, orgID, err := s.parseOrgCall(ctx, req.GetCaller(), req.GetOrgId())
	if err != nil {
		return nil, err
	}
	list, err := s.svc.ListGitHubInstallations(ctx, p, orgID)
	if err != nil {
		return nil, mapError(err)
	}
	out := make([]*githubv1.GitHubInstallationInfo, 0, len(list))
	for i := range list {
		out = append(out, toProtoInstallation(&list[i]))
	}
	return &githubv1.ListGitHubInstallationsResponse{Installations: out}, nil
}

// DisconnectGitHubInstallation unlinks a GitHub installation from an organization.
func (s *Server) DisconnectGitHubInstallation(ctx context.Context, req *githubv1.DisconnectGitHubInstallationRequest) (*githubv1.DisconnectGitHubInstallationResponse, error) {
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "request cannot be nil")
	}
	p, orgID, err := s.parseOrgCall(ctx, req.GetCaller(), req.GetOrgId())
	if err != nil {
		return nil, err
	}
	if err := s.svc.DisconnectGitHubInstallation(ctx, p, orgID, req.GetInstallationId()); err != nil {
		return nil, mapError(err)
	}

	s.emitAudit(ctx, p, orgID, pkgAudit.ActionGitHubInstallationDisconnected, strconv.FormatInt(req.GetInstallationId(), 10), map[string]any{
		"installation_id": req.GetInstallationId(),
	})

	return &githubv1.DisconnectGitHubInstallationResponse{Message: "disconnected successfully"}, nil
}

// GetGitHubInstallationToken exchanges organization permissions and caller principal for a scoped token.
func (s *Server) GetGitHubInstallationToken(ctx context.Context, req *githubv1.GetGitHubInstallationTokenRequest) (*githubv1.GetGitHubInstallationTokenResponse, error) {
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "request cannot be nil")
	}
	p, orgID, err := s.parseOrgCall(ctx, req.GetCaller(), req.GetOrgId())
	if err != nil {
		return nil, err
	}
	tok, instID, exp, err := s.svc.GetInstallationToken(ctx, p, orgID, req.GetInstallationId())
	if err != nil {
		return nil, mapError(err)
	}
	return &githubv1.GetGitHubInstallationTokenResponse{
		Token:          tok,
		InstallationId: instID,
		ExpiresAtUnix:  exp.Unix(),
	}, nil
}

// VerifyOrgInstallation implements GitHubInternalServiceServer for trusted internal microservices.
func (s *Server) VerifyOrgInstallation(ctx context.Context, req *githubv1.VerifyOrgInstallationRequest) (*githubv1.VerifyOrgInstallationResponse, error) {
	if s.serviceAuth.Enabled && !grpcauth.IsTrustedService(ctx) {
		return nil, status.Error(codes.Unauthenticated, "trusted service authentication required")
	}
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "request cannot be nil")
	}
	if s.svc == nil {
		return nil, status.Error(codes.Unimplemented, "github service not configured")
	}
	orgID, err := uuid.Parse(strings.TrimSpace(req.GetOrgId()))
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, "invalid org_id")
	}
	active, err := s.svc.VerifyActiveOrgInstallation(ctx, orgID, req.GetInstallationId())
	if err != nil {
		return nil, mapError(err)
	}
	return &githubv1.VerifyOrgInstallationResponse{Active: active}, nil
}

// HandleGitHubWebhook processes raw GitHub App webhook deliveries over gRPC.
func (s *Server) HandleGitHubWebhook(ctx context.Context, req *githubv1.HandleGitHubWebhookRequest) (*githubv1.HandleGitHubWebhookResponse, error) {
	if s.serviceAuth.Enabled && !grpcauth.IsTrustedService(ctx) {
		return nil, status.Error(codes.Unauthenticated, "trusted service authentication required")
	}
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "request cannot be nil")
	}
	st, err := s.svc.HandleGitHubWebhook(ctx, req.GetPayload(), req.GetSignatureHeader(), req.GetEventType(), req.GetDeliveryId())
	if err != nil {
		return nil, mapError(err)
	}
	return &githubv1.HandleGitHubWebhookResponse{Status: st}, nil
}

// ListRepositories returns repositories accessible to the installation.
func (s *Server) ListRepositories(ctx context.Context, req *githubv1.ListRepositoriesRequest) (*githubv1.ListRepositoriesResponse, error) {
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "request cannot be nil")
	}
	p, orgID, err := s.parseOrgCall(ctx, req.GetCaller(), req.GetOrgId())
	if err != nil {
		return nil, err
	}

	repos, err := s.svc.ListRepositories(ctx, p, orgID, req.GetInstallationId())
	if err != nil {
		return nil, mapError(err)
	}

	out := make([]*githubv1.GitHubRepositoryInfo, 0, len(repos))
	for _, r := range repos {
		out = append(out, &githubv1.GitHubRepositoryInfo{
			Id:            r.ID,
			Owner:         r.Owner,
			Name:          r.Name,
			FullName:      r.FullName,
			Private:       r.Private,
			DefaultBranch: r.DefaultBranch,
			HtmlUrl:       r.HTMLURL,
			UpdatedAt:     r.UpdatedAt,
			PushedAt:      r.PushedAt,
			Description:   r.Description,
			Language:      r.Language,
		})
	}
	return &githubv1.ListRepositoriesResponse{Repositories: out}, nil
}

// ListBranches returns branches for owner/repo.
func (s *Server) ListBranches(ctx context.Context, req *githubv1.ListBranchesRequest) (*githubv1.ListBranchesResponse, error) {
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "request cannot be nil")
	}
	p, orgID, err := s.parseOrgCall(ctx, req.GetCaller(), req.GetOrgId())
	if err != nil {
		return nil, err
	}

	branches, err := s.svc.ListBranches(ctx, p, orgID, req.GetInstallationId(), req.GetOwner(), req.GetRepo())
	if err != nil {
		return nil, mapError(err)
	}

	out := make([]*githubv1.GitHubBranchInfo, 0, len(branches))
	for _, b := range branches {
		out = append(out, &githubv1.GitHubBranchInfo{
			Name:      b.Name,
			CommitSha: b.CommitSHA,
			Protected: b.Protected,
		})
	}
	return &githubv1.ListBranchesResponse{Branches: out}, nil
}

// ListDirectories returns canonical root directory paths for owner/repo at ref along with structured entries and tree.
func (s *Server) ListDirectories(ctx context.Context, req *githubv1.ListDirectoriesRequest) (*githubv1.ListDirectoriesResponse, error) {
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "request cannot be nil")
	}
	p, orgID, err := s.parseOrgCall(ctx, req.GetCaller(), req.GetOrgId())
	if err != nil {
		return nil, err
	}

	res, err := s.svc.ListDirectories(ctx, p, orgID, req.GetInstallationId(), req.GetOwner(), req.GetRepo(), req.GetRef(), req.GetPath())
	if err != nil {
		return nil, mapError(err)
	}

	currentEntry := toProtoDirectoryEntry(res.CurrentDirectory)
	childEntries := make([]*githubv1.DirectoryEntry, 0, len(res.Children))
	childNodes := make([]*githubv1.DirectoryNode, 0, len(res.Children))

	for _, ch := range res.Children {
		ce := toProtoDirectoryEntry(ch)
		childEntries = append(childEntries, ce)
		childNodes = append(childNodes, toProtoDirectoryNode(ch, nil))
	}

	rootNode := toProtoDirectoryNode(res.CurrentDirectory, childNodes)

	allEntries := make([]*githubv1.DirectoryEntry, 0, 1+len(childEntries))
	allEntries = append(allEntries, currentEntry)
	allEntries = append(allEntries, childEntries...)

	dirs := make([]string, 0, 1+len(childEntries))
	dirs = append(dirs, res.CurrentDirectory.Path)
	for _, ch := range res.Children {
		dirs = append(dirs, ch.Path)
	}
	// If caller queried root and full directories catalog is available, preserve it for backwards compatibility
	if (req.GetPath() == "" || req.GetPath() == "/") && len(res.Directories) > len(dirs) {
		dirs = res.Directories
	}

	return &githubv1.ListDirectoriesResponse{
		Directories:      dirs,
		Entries:          allEntries,
		Root:             rootNode,
		CurrentDirectory: currentEntry,
		Children:         childEntries,
	}, nil
}

func toProtoDirectoryEntry(d client.DirectoryInfo) *githubv1.DirectoryEntry {
	return &githubv1.DirectoryEntry{
		Path:                     d.Path,
		Name:                     d.Name,
		ParentPath:               d.ParentPath,
		DetectedPreset:           d.DetectedPreset,
		SuggestedInstallCommand:  d.SuggestedInstallCommand,
		SuggestedBuildCommand:    d.SuggestedBuildCommand,
		SuggestedRunCommand:      d.SuggestedRunCommand,
		SuggestedOutputDirectory: d.SuggestedOutputDirectory,
		HasChildren:              d.HasChildren,
	}
}

func toProtoDirectoryNode(d client.DirectoryInfo, children []*githubv1.DirectoryNode) *githubv1.DirectoryNode {
	return &githubv1.DirectoryNode{
		Path:                     d.Path,
		Name:                     d.Name,
		Children:                 children,
		DetectedPreset:           d.DetectedPreset,
		SuggestedInstallCommand:  d.SuggestedInstallCommand,
		SuggestedBuildCommand:    d.SuggestedBuildCommand,
		SuggestedRunCommand:      d.SuggestedRunCommand,
		SuggestedOutputDirectory: d.SuggestedOutputDirectory,
		HasChildren:              d.HasChildren,
	}
}

func toProtoInstallation(inst *domain.GitHubInstallation) *githubv1.GitHubInstallationInfo {
	if inst == nil {
		return nil
	}
	return &githubv1.GitHubInstallationInfo{
		Id:                  inst.ID.String(),
		OrgId:               inst.OrganizationID.String(),
		InstallationId:      inst.InstallationID,
		AccountLogin:        inst.AccountLogin,
		AccountType:         inst.AccountType,
		RepositorySelection: inst.RepositorySelection,
		Status:              inst.Status,
		CreatedByUserId:     inst.CreatedByUserID.String(),
		CreatedAt:           timestamppb.New(inst.CreatedAt),
		UpdatedAt:           timestamppb.New(inst.UpdatedAt),
	}
}

func mapError(err error) error {
	if err == nil {
		return nil
	}
	if _, ok := status.FromError(err); ok {
		return err
	}

	switch {
	case errors.Is(err, client.ErrInvalidInput),
		errors.Is(err, domain.ErrInvalidInstallation),
		errors.Is(err, provider.ErrInvalidInstallationState),
		errors.Is(err, webhook.ErrInvalidPayload):
		return status.Error(codes.InvalidArgument, err.Error())

	case errors.Is(err, domain.ErrInstallationAlreadyLinked):
		return status.Error(codes.AlreadyExists, err.Error())

	case errors.Is(err, domain.ErrInstallationNotFound),
		errors.Is(err, provider.ErrInstallationNotFound),
		errors.Is(err, client.ErrNotFound):
		return status.Error(codes.NotFound, err.Error())

	case errors.Is(err, service.ErrPermissionDenied):
		return status.Error(codes.PermissionDenied, err.Error())

	case errors.Is(err, provider.ErrGitHubAppNotConfigured):
		return status.Error(codes.FailedPrecondition, err.Error())

	case errors.Is(err, service.ErrUnauthenticated),
		errors.Is(err, webhook.ErrMissingSignature),
		errors.Is(err, webhook.ErrInvalidSignature),
		errors.Is(err, client.ErrUnauthorized):
		return status.Error(codes.Unauthenticated, err.Error())

	case errors.Is(err, webhook.ErrPayloadTooLarge),
		errors.Is(err, client.ErrRateLimited):
		return status.Error(codes.ResourceExhausted, err.Error())

	case errors.Is(err, provider.ErrGitHubAppAPI):
		return status.Error(codes.Unavailable, err.Error())

	case errors.Is(err, client.ErrUpstream):
		return status.Error(codes.Unavailable, "github upstream service unavailable")

	default:
		return status.Error(codes.Internal, "internal github service error")
	}
}

func (s *Server) emitAudit(ctx context.Context, p authz.Principal, orgID uuid.UUID, action pkgAudit.Action, resourceID string, meta map[string]any) {
	if s.auditEmitter == nil {
		return
	}
	actorType := pkgAudit.ActorTypeUser
	if p.Kind == pkgAudit.ActorTypeAPIToken {
		actorType = pkgAudit.ActorTypeAPIToken
	}
	var actorUserID *uuid.UUID
	if p.UserID != uuid.Nil {
		uid := p.UserID
		actorUserID = &uid
	}
	clientCtx := pkgAudit.ExtractClientContext(ctx)
	_ = s.auditEmitter.Emit(ctx, pkgAudit.Event{
		Service:        pkgAudit.ServiceGitHub,
		Action:         action.String(),
		Status:         pkgAudit.StatusSuccess,
		OrganizationID: &orgID,
		Actor: pkgAudit.Actor{
			UserID: actorUserID,
			Type:   actorType,
		},
		Target: pkgAudit.Target{
			Type: pkgAudit.TargetTypeGitHubInstallation,
			ID:   resourceID,
		},
		ClientContext: clientCtx,
		Metadata:      meta,
	})
}
