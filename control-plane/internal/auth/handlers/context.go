package handlers

import (
	"context"
	"net"
	"strings"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	authv1 "github.com/skxm03/kr0n-backend/control-plane/gen/auth/v1"
	"github.com/skxm03/kr0n-backend/control-plane/internal/auth/domain"
	"github.com/skxm03/kr0n-backend/control-plane/pkg/authz"
	"github.com/skxm03/kr0n-backend/control-plane/pkg/grpcauth"
)

// getMetadata retrieves incoming or outgoing metadata from ctx.
func getMetadata(ctx context.Context) (metadata.MD, bool) {
	if md, ok := metadata.FromIncomingContext(ctx); ok {
		return md, true
	}
	return metadata.FromOutgoingContext(ctx)
}

// metadataValue returns the first non-empty value for key from gRPC metadata.
func metadataValue(ctx context.Context, key string) string {
	md, ok := getMetadata(ctx)
	if !ok {
		return ""
	}
	vals := md.Get(key)
	if len(vals) == 0 {
		return ""
	}
	return strings.TrimSpace(vals[0])
}

// extractClientIP retrieves client IP from metadata or fallback.
func extractClientIP(ctx context.Context, fallback string) *net.IP {
	raw := fallback
	if mdIP := metadataValue(ctx, "x-client-ip"); mdIP != "" {
		raw = mdIP
	}
	if raw == "" {
		return nil
	}
	if parsed := net.ParseIP(strings.TrimSpace(raw)); parsed != nil {
		return &parsed
	}
	return nil
}

// extractUserAgent retrieves user agent from metadata or fallback.
func extractUserAgent(ctx context.Context, fallback string) *string {
	ua := fallback
	if mdUA := metadataValue(ctx, "x-user-agent"); mdUA != "" {
		ua = mdUA
	}
	if ua == "" {
		return nil
	}
	return &ua
}

// ParseCallerPrincipal resolves the authenticated caller principal from either the request's
// CallerPrincipal passport or verified X-Passport-* gRPC transport metadata from a trusted service.
func (s *Server) ParseCallerPrincipal(ctx context.Context, c *authv1.CallerPrincipal) (domain.Principal, error) {
	if s.serviceAuth.Enabled && !IsTrustedService(ctx) {
		return domain.Principal{}, status.Error(codes.Unauthenticated, "caller principal rejected: untrusted service boundary")
	}

	if c != nil && strings.TrimSpace(c.GetUserId()) != "" {
		p, err := authz.FromCallerPrincipal(c)
		if err != nil {
			return domain.Principal{}, status.Error(codes.InvalidArgument, err.Error())
		}
		return p, nil
	}

	if IsTrustedService(ctx) {
		if pass, ok := grpcauth.ExtractPassportMetadata(ctx); ok {
			return authz.FromPassport(pass), nil
		}
	}

	return domain.Principal{}, status.Error(codes.Unauthenticated, "authentication required: missing caller passport")
}

func actorTypeFromPrincipal(p domain.Principal) string {
	if p.Kind == domain.ActorTypeAPIToken {
		return domain.ActorTypeAPIToken
	}
	return domain.ActorTypeUser
}

func requireSessionPrincipal(p domain.Principal) error {
	if p.Kind == domain.ActorTypeAPIToken {
		return status.Error(codes.PermissionDenied, "api tokens cannot access session-only endpoints")
	}
	return nil
}
