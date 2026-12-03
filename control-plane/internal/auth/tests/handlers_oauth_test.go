package tests

import (
	"context"
	"net"
	"testing"

	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	authv1 "github.com/skxm03/kr0n-backend/control-plane/gen/auth/v1"
	"github.com/skxm03/kr0n-backend/control-plane/internal/auth/domain"
	"github.com/skxm03/kr0n-backend/control-plane/internal/auth/handlers"
	"github.com/skxm03/kr0n-backend/control-plane/internal/auth/service"
)

type stubOAuthProvider struct {
	configured bool
	profile    *domain.OAuthProfile
	err        error
	exchanged  bool
}

func (s *stubOAuthProvider) Configured() bool { return s.configured }
func (s *stubOAuthProvider) Start() (string, string, string, error) {
	return "https://provider.example/auth", "state-1", "verifier-1", nil
}
func (s *stubOAuthProvider) ExchangeAndFetchProfile(_ context.Context, _, _ string) (*domain.OAuthProfile, error) {
	s.exchanged = true
	return s.profile, s.err
}

func TestCompleteOAuth_StateCSRFValidation(t *testing.T) {
	userID := uuid.New()
	regSvc := &mockRegistrationService{
		resolveOAuthFunc: func(_ context.Context, p domain.OAuthProfile) (*domain.User, error) {
			return &domain.User{
				ID:          userID,
				Email:       p.Email,
				DisplayName: p.DisplayName,
				Status:      domain.StatusActive,
			}, nil
		},
	}
	sessSvc := &mockSessionService{
		createSessForUserFunc: func(_ context.Context, u *domain.User, _ *string, _ *net.IP) (*service.LoginResult, error) {
			return &service.LoginResult{
				AccessToken:  "access-tok",
				RefreshToken: "refresh-tok",
				User:         u,
			}, nil
		},
	}

	makeProvider := func(provider string) *stubOAuthProvider {
		return &stubOAuthProvider{
			configured: true,
			profile: &domain.OAuthProfile{
				Provider:       provider,
				ProviderUserID: "uid-42",
				Email:          "alice@example.com",
				EmailVerified:  true,
				DisplayName:    "Alice",
			},
		}
	}

	t.Run("github rejects missing state query param", func(t *testing.T) {
		p := makeProvider("github")
		srv := handlers.NewServer(regSvc, sessSvc, handlers.WithGitHubOAuth(p))
		ctx := metadata.NewIncomingContext(context.Background(), metadata.Pairs(
			"x-oauth-state", "expected-state",
			"x-code-verifier", "pkce-verifier",
		))
		_, err := srv.CompleteGitHubOAuth(ctx, &authv1.CompleteGitHubOAuthRequest{Code: "code-1"})
		if status.Code(err) != codes.InvalidArgument {
			t.Fatalf("expected InvalidArgument, got %v", err)
		}
		if p.exchanged {
			t.Fatal("provider exchange must not run when state is missing")
		}
	})

	t.Run("github rejects missing state cookie metadata", func(t *testing.T) {
		p := makeProvider("github")
		srv := handlers.NewServer(regSvc, sessSvc, handlers.WithGitHubOAuth(p))
		ctx := metadata.NewIncomingContext(context.Background(), metadata.Pairs(
			"x-code-verifier", "pkce-verifier",
		))
		_, err := srv.CompleteGitHubOAuth(ctx, &authv1.CompleteGitHubOAuthRequest{Code: "code-1", State: "forged-state"})
		if status.Code(err) != codes.InvalidArgument {
			t.Fatalf("expected InvalidArgument, got %v", err)
		}
		if p.exchanged {
			t.Fatal("provider exchange must not run when cookie state is missing")
		}
	})

	t.Run("google rejects mismatched state (CSRF)", func(t *testing.T) {
		p := makeProvider("google")
		srv := handlers.NewServer(regSvc, sessSvc, handlers.WithGoogleOAuth(p))
		ctx := metadata.NewIncomingContext(context.Background(), metadata.Pairs(
			"x-oauth-state", "legit-state",
			"x-code-verifier", "pkce-verifier",
		))
		_, err := srv.CompleteGoogleOAuth(ctx, &authv1.CompleteGoogleOAuthRequest{Code: "code-1", State: "attacker-state"})
		if status.Code(err) != codes.InvalidArgument {
			t.Fatalf("expected InvalidArgument, got %v", err)
		}
		if p.exchanged {
			t.Fatal("provider exchange must not run on state mismatch")
		}
	})

	t.Run("google rejects missing code_verifier", func(t *testing.T) {
		p := makeProvider("google")
		srv := handlers.NewServer(regSvc, sessSvc, handlers.WithGoogleOAuth(p))
		ctx := metadata.NewIncomingContext(context.Background(), metadata.Pairs(
			"x-oauth-state", "matching-state",
		))
		_, err := srv.CompleteGoogleOAuth(ctx, &authv1.CompleteGoogleOAuthRequest{Code: "code-1", State: "matching-state"})
		if status.Code(err) != codes.InvalidArgument {
			t.Fatalf("expected InvalidArgument, got %v", err)
		}
		if p.exchanged {
			t.Fatal("provider exchange must not run without code_verifier")
		}
	})

	t.Run("github succeeds when state matches and verifier present", func(t *testing.T) {
		p := makeProvider("github")
		srv := handlers.NewServer(regSvc, sessSvc, handlers.WithGitHubOAuth(p))
		ctx := metadata.NewIncomingContext(context.Background(), metadata.Pairs(
			"x-oauth-state", "valid-state-token",
			"x-code-verifier", "pkce-verifier",
		))
		resp, err := srv.CompleteGitHubOAuth(ctx, &authv1.CompleteGitHubOAuthRequest{
			Code:  "code-1",
			State: "valid-state-token",
		})
		if err != nil {
			t.Fatalf("expected success, got %v", err)
		}
		if !p.exchanged || resp.AccessToken != "access-tok" || resp.User.GetId() != userID.String() {
			t.Fatalf("unexpected response: %+v (exchanged=%v)", resp, p.exchanged)
		}
	})
}

func TestSessionOnlyEndpoints_RejectAPITokens(t *testing.T) {
	srv := handlers.NewServer(&mockRegistrationService{}, &mockSessionService{})
	apiTokenCaller := &authv1.CallerPrincipal{
		UserId:     uuid.NewString(),
		Kind:       domain.ActorTypeAPIToken,
		TokenOrgId: uuid.NewString(),
	}
	ctx := context.Background()

	if _, err := srv.GetMe(ctx, &authv1.GetMeRequest{Caller: apiTokenCaller}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("GetMe must reject api_token, got %v", err)
	}
	if _, err := srv.ListSessions(ctx, &authv1.ListSessionsRequest{Caller: apiTokenCaller}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("ListSessions must reject api_token, got %v", err)
	}
	if _, err := srv.RevokeSession(ctx, &authv1.RevokeSessionRequest{Caller: apiTokenCaller, SessionId: uuid.NewString()}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("RevokeSession must reject api_token, got %v", err)
	}
	if _, err := srv.ChangePassword(ctx, &authv1.ChangePasswordRequest{Caller: apiTokenCaller, CurrentPassword: "a", NewPassword: "b"}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("ChangePassword must reject api_token, got %v", err)
	}
	if _, err := srv.CreateOrganization(ctx, &authv1.CreateOrganizationRequest{Caller: apiTokenCaller, Name: "Test"}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("CreateOrganization must reject api_token, got %v", err)
	}
}
