package oauth

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/skxm03/kr0n-backend/control-plane/internal/auth/repository"
)

var (
	// ErrGoogleNotConfigured indicates Google OAuth credentials are not configured.
	ErrGoogleNotConfigured = errors.New("google oauth is not configured")
	// ErrGoogleExchangeFailed indicates the OAuth authorization code exchange or profile fetch failed.
	ErrGoogleExchangeFailed = errors.New("google oauth code exchange failed")
)

// GoogleConfig configures the Google OAuth 2.0 + PKCE client.
type GoogleConfig struct {
	ClientID     string
	ClientSecret string
	RedirectURL  string
	AuthorizeURL string
	TokenURL     string
	UserInfoURL  string
	HTTPClient   *http.Client
}

// GoogleProvider implements Google OAuth 2.0 with PKCE (S256).
type GoogleProvider struct {
	cfg GoogleConfig
}

// NewGoogleProvider creates a GoogleProvider with standard Google OIDC endpoints.
func NewGoogleProvider(cfg GoogleConfig) *GoogleProvider {
	if cfg.AuthorizeURL == "" {
		cfg.AuthorizeURL = "https://accounts.google.com/o/oauth2/v2/auth"
	}
	if cfg.TokenURL == "" {
		cfg.TokenURL = "https://oauth2.googleapis.com/token"
	}
	if cfg.UserInfoURL == "" {
		cfg.UserInfoURL = "https://openidconnect.googleapis.com/v1/userinfo"
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 10 * time.Second}
	}
	return &GoogleProvider{cfg: cfg}
}

// Configured reports whether client_id, client_secret, and redirect_url are configured.
func (p *GoogleProvider) Configured() bool {
	return p != nil &&
		strings.TrimSpace(p.cfg.ClientID) != "" &&
		strings.TrimSpace(p.cfg.ClientSecret) != "" &&
		strings.TrimSpace(p.cfg.RedirectURL) != ""
}

// Start generates state, PKCE code_verifier, and the Google authorize URL.
func (p *GoogleProvider) Start() (authorizeURL, state, codeVerifier string, err error) {
	if !p.Configured() {
		return "", "", "", ErrGoogleNotConfigured
	}
	state, codeVerifier, challenge, err := generatePKCEState()
	if err != nil {
		return "", "", "", err
	}
	authorizeURL, err = buildAuthorizeURL(p.cfg.AuthorizeURL, url.Values{
		"client_id":             {p.cfg.ClientID},
		"redirect_uri":          {p.cfg.RedirectURL},
		"response_type":         {"code"},
		"scope":                 {"openid email profile"},
		"state":                 {state},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"access_type":           {"offline"},
		"prompt":                {"select_account"},
	})
	if err != nil {
		return "", "", "", err
	}
	return authorizeURL, state, codeVerifier, nil
}

// ExchangeAndFetchProfile exchanges an OAuth code + PKCE verifier for a Google access token
// and fetches the user's verified profile information.
func (p *GoogleProvider) ExchangeAndFetchProfile(ctx context.Context, code, codeVerifier string) (*repository.OAuthProfile, error) {
	if !p.Configured() {
		return nil, ErrGoogleNotConfigured
	}
	if strings.TrimSpace(code) == "" || strings.TrimSpace(codeVerifier) == "" {
		return nil, ErrGoogleExchangeFailed
	}

	form := url.Values{
		"client_id":     {p.cfg.ClientID},
		"client_secret": {p.cfg.ClientSecret},
		"code":          {code},
		"grant_type":    {"authorization_code"},
		"redirect_uri":  {p.cfg.RedirectURL},
		"code_verifier": {strings.TrimSpace(codeVerifier)},
	}
	accessToken, err := exchangeOAuthToken(ctx, p.cfg.HTTPClient, p.cfg.TokenURL, form, "google", ErrGoogleExchangeFailed)
	if err != nil {
		return nil, err
	}

	var googleUser struct {
		Sub           string `json:"sub"`
		Name          string `json:"name"`
		GivenName     string `json:"given_name"`
		FamilyName    string `json:"family_name"`
		Picture       string `json:"picture"`
		Email         string `json:"email"`
		EmailVerified any    `json:"email_verified"`
	}
	if err := fetchOAuthJSON(ctx, p.cfg.HTTPClient, p.cfg.UserInfoURL, accessToken, "application/json", "google", ErrGoogleExchangeFailed, &googleUser); err != nil {
		return nil, err
	}
	if strings.TrimSpace(googleUser.Sub) == "" {
		return nil, ErrGoogleExchangeFailed
	}

	var isEmailVerified bool
	switch v := googleUser.EmailVerified.(type) {
	case bool:
		isEmailVerified = v
	case string:
		isEmailVerified = strings.EqualFold(v, "true")
	}
	if !isEmailVerified || strings.TrimSpace(googleUser.Email) == "" {
		return nil, repository.ErrOAuthEmailNotVerified
	}

	displayName := strings.TrimSpace(googleUser.Name)
	if displayName == "" {
		displayName = strings.TrimSpace(googleUser.GivenName + " " + googleUser.FamilyName)
	}
	if displayName == "" {
		displayName = strings.Split(googleUser.Email, "@")[0]
	}
	var avatar *string
	if a := strings.TrimSpace(googleUser.Picture); a != "" {
		avatar = &a
	}

	return &repository.OAuthProfile{
		Provider:       "google",
		ProviderUserID: strings.TrimSpace(googleUser.Sub),
		Email:          strings.TrimSpace(googleUser.Email),
		EmailVerified:  true,
		DisplayName:    displayName,
		AvatarURL:      avatar,
	}, nil
}
