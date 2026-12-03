package oauth

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/skxm03/kr0n-backend/control-plane/internal/auth/repository"
)

var (
	// ErrNotConfigured indicates GitHub OAuth credentials are not configured.
	ErrNotConfigured = errors.New("github oauth is not configured")
	// ErrExchangeFailed indicates the OAuth authorization code exchange or profile fetch failed.
	ErrExchangeFailed = errors.New("github oauth code exchange failed")
)

// GitHubConfig configures the GitHub OAuth 2.0 + PKCE client.
type GitHubConfig struct {
	ClientID     string
	ClientSecret string
	RedirectURL  string
	AuthorizeURL string
	TokenURL     string
	APIURL       string
	HTTPClient   *http.Client
}

// GitHubProvider implements GitHub OAuth 2.0 with PKCE (S256).
type GitHubProvider struct {
	cfg GitHubConfig
}

// NewGitHubProvider creates a GitHubProvider with sensible production defaults.
func NewGitHubProvider(cfg GitHubConfig) *GitHubProvider {
	if cfg.AuthorizeURL == "" {
		cfg.AuthorizeURL = "https://github.com/login/oauth/authorize"
	}
	if cfg.TokenURL == "" {
		cfg.TokenURL = "https://github.com/login/oauth/access_token"
	}
	if cfg.APIURL == "" {
		cfg.APIURL = "https://api.github.com"
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 10 * time.Second}
	}
	return &GitHubProvider{cfg: cfg}
}

// Configured reports whether client_id, client_secret, and redirect_url are all non-empty.
func (p *GitHubProvider) Configured() bool {
	return p != nil &&
		strings.TrimSpace(p.cfg.ClientID) != "" &&
		strings.TrimSpace(p.cfg.ClientSecret) != "" &&
		strings.TrimSpace(p.cfg.RedirectURL) != ""
}

// Start generates a 32-byte state, a 32-byte PKCE code_verifier, and the GitHub authorize URL.
func (p *GitHubProvider) Start() (authorizeURL, state, codeVerifier string, err error) {
	if !p.Configured() {
		return "", "", "", ErrNotConfigured
	}
	state, codeVerifier, challenge, err := generatePKCEState()
	if err != nil {
		return "", "", "", err
	}
	authorizeURL, err = buildAuthorizeURL(p.cfg.AuthorizeURL, url.Values{
		"client_id":             {p.cfg.ClientID},
		"redirect_uri":          {p.cfg.RedirectURL},
		"response_type":         {"code"},
		"scope":                 {"read:user user:email"},
		"state":                 {state},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
	})
	if err != nil {
		return "", "", "", err
	}
	return authorizeURL, state, codeVerifier, nil
}

// ExchangeAndFetchProfile exchanges an OAuth code + PKCE verifier for a GitHub access token
// and fetches the user's profile and verified primary email.
func (p *GitHubProvider) ExchangeAndFetchProfile(ctx context.Context, code, codeVerifier string) (*repository.OAuthProfile, error) {
	if !p.Configured() {
		return nil, ErrNotConfigured
	}
	if strings.TrimSpace(code) == "" || strings.TrimSpace(codeVerifier) == "" {
		return nil, ErrExchangeFailed
	}

	form := url.Values{
		"client_id":     {p.cfg.ClientID},
		"client_secret": {p.cfg.ClientSecret},
		"code":          {code},
		"redirect_uri":  {p.cfg.RedirectURL},
		"code_verifier": {strings.TrimSpace(codeVerifier)},
	}
	accessToken, err := exchangeOAuthToken(ctx, p.cfg.HTTPClient, p.cfg.TokenURL, form, "github", ErrExchangeFailed)
	if err != nil {
		return nil, err
	}

	var ghUser struct {
		ID        int64  `json:"id"`
		Login     string `json:"login"`
		Name      string `json:"name"`
		AvatarURL string `json:"avatar_url"`
	}
	if err := fetchOAuthJSON(ctx, p.cfg.HTTPClient, strings.TrimRight(p.cfg.APIURL, "/")+"/user", accessToken, "application/vnd.github+json", "github", ErrExchangeFailed, &ghUser); err != nil {
		return nil, err
	}
	if ghUser.ID == 0 {
		return nil, ErrExchangeFailed
	}

	var ghEmails []struct {
		Email    string `json:"email"`
		Primary  bool   `json:"primary"`
		Verified bool   `json:"verified"`
	}
	if err := fetchOAuthJSON(ctx, p.cfg.HTTPClient, strings.TrimRight(p.cfg.APIURL, "/")+"/user/emails", accessToken, "application/vnd.github+json", "github", ErrExchangeFailed, &ghEmails); err != nil {
		return nil, err
	}

	var verifiedEmail string
	for _, e := range ghEmails {
		if e.Verified && e.Primary && strings.TrimSpace(e.Email) != "" {
			verifiedEmail = strings.TrimSpace(e.Email)
			break
		}
		if e.Verified && verifiedEmail == "" && strings.TrimSpace(e.Email) != "" {
			verifiedEmail = strings.TrimSpace(e.Email)
		}
	}
	if verifiedEmail == "" {
		return nil, repository.ErrOAuthEmailNotVerified
	}

	displayName := strings.TrimSpace(ghUser.Name)
	if displayName == "" {
		displayName = strings.TrimSpace(ghUser.Login)
	}
	var avatar *string
	if a := strings.TrimSpace(ghUser.AvatarURL); a != "" {
		avatar = &a
	}

	return &repository.OAuthProfile{
		Provider:       "github",
		ProviderUserID: strconv.FormatInt(ghUser.ID, 10),
		Email:          verifiedEmail,
		EmailVerified:  true,
		DisplayName:    displayName,
		AvatarURL:      avatar,
	}, nil
}
