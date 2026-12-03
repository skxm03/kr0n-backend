package oauth

import (
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/skxm03/kr0n-backend/control-plane/internal/gateway/dynamic/config"
)

const (
	DefaultFrontendURL     = "http://localhost:3000"
	AccessTokenCookieName  = "access_token"
	RefreshTokenCookieName = "refresh_token"
	GitHubVerifierCookie   = "github_oauth_verifier"
	GitHubStateCookie      = "github_oauth_state"
	GoogleVerifierCookie   = "google_oauth_verifier"
	GoogleStateCookie      = "google_oauth_state"
)

var (
	cfgMu               sync.RWMutex
	configuredFrontend  string
	cookieSecureSet     bool
	configuredSecCookie bool
)

// Configure sets the gateway-wide FrontendURL and CookieSecure flag from loaded Config.
func Configure(frontendURL string, cookieSecure bool) {
	cfgMu.Lock()
	defer cfgMu.Unlock()
	configuredFrontend = strings.TrimRight(strings.TrimSpace(frontendURL), "/")
	configuredSecCookie = cookieSecure
	cookieSecureSet = true
}

// ResetConfig clears any explicit Configure() state (intended for tests).
func ResetConfig() {
	cfgMu.Lock()
	defer cfgMu.Unlock()
	configuredFrontend = ""
	configuredSecCookie = false
	cookieSecureSet = false
}

// FrontendURL returns the configured FrontendURL (or FRONTEND_URL env / default "http://localhost:3000"),
// ensuring trailing slashes are trimmed.
func FrontendURL() string {
	cfgMu.RLock()
	u := configuredFrontend
	cfgMu.RUnlock()
	if u != "" {
		return u
	}
	u = strings.TrimSpace(os.Getenv("FRONTEND_URL"))
	if u == "" {
		return DefaultFrontendURL
	}
	return strings.TrimRight(u, "/")
}

// CookieSecure reports whether auth and OAuth cookies should carry the Secure attribute.
func CookieSecure() bool {
	cfgMu.RLock()
	set := cookieSecureSet
	sec := configuredSecCookie
	cfgMu.RUnlock()
	if set {
		return sec
	}
	return strings.HasPrefix(strings.ToLower(FrontendURL()), "https://")
}

// FrontendRedirectURL constructs a redirect target URL for the given path on the frontend,
// appending rawQuery if present.
func FrontendRedirectURL(path string, rawQuery string) string {
	base := FrontendURL()
	if path != "" && !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	target := fmt.Sprintf("%s%s", base, path)
	if rawQuery != "" {
		target += "?" + rawQuery
	}
	return target
}

// RedirectToFrontend writes an HTTP 302 redirect to the specified frontend path with query params preserved.
func RedirectToFrontend(w http.ResponseWriter, r *http.Request, path string) {
	http.Redirect(w, r, FrontendRedirectURL(path, r.URL.RawQuery), http.StatusFound)
}

// IsGitHubAppInstallation reports whether the HTTP request query indicates a GitHub App
// installation or setup redirect from GitHub (containing "installation_id" or "setup_action").
func IsGitHubAppInstallation(r *http.Request) bool {
	q := r.URL.Query()
	return q.Get("installation_id") != "" || q.Get("setup_action") != ""
}

// GitHubAppRedirectHandler intercepts GitHub App post-installation redirects landing on
// the OAuth callback endpoint and redirects them to the frontend app callback page.
func GitHubAppRedirectHandler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if IsGitHubAppInstallation(r) {
			RedirectToFrontend(w, r, "/github/callback")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// SetAuthCookies writes HttpOnly, SameSite cookies for access_token and refresh_token,
// ensuring tokens are never exposed in JavaScript or HTTP response bodies (mitigating XSS).
func SetAuthCookies(w http.ResponseWriter, accessToken, refreshToken string) {
	secure := CookieSecure()
	if accessToken != "" {
		http.SetCookie(w, &http.Cookie{
			Name:     AccessTokenCookieName,
			Value:    accessToken,
			Path:     "/",
			HttpOnly: true,
			Secure:   secure,
			SameSite: http.SameSiteLaxMode,
			MaxAge:   900, // 15 minutes default
		})
	}
	if refreshToken != "" {
		http.SetCookie(w, &http.Cookie{
			Name:     RefreshTokenCookieName,
			Value:    refreshToken,
			Path:     "/",
			HttpOnly: true,
			Secure:   secure,
			SameSite: http.SameSiteLaxMode,
			MaxAge:   30 * 24 * 3600, // 30 days
		})
	}
}

// ClearAuthCookies invalidates access_token and refresh_token cookies upon logout.
func ClearAuthCookies(w http.ResponseWriter) {
	secure := CookieSecure()
	http.SetCookie(w, &http.Cookie{
		Name:     AccessTokenCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
		Expires:  time.Unix(0, 0),
	})
	http.SetCookie(w, &http.Cookie{
		Name:     RefreshTokenCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
		Expires:  time.Unix(0, 0),
	})
}

// ClearVerifierCookie wipes the OAuth PKCE code verifier (or state) cookie.
func ClearVerifierCookie(w http.ResponseWriter, cookieName string) {
	if cookieName == "" {
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     cookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   CookieSecure(),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
		Expires:  time.Unix(0, 0),
	})
}

// SetVerifierCookie sets a short-lived HttpOnly cookie for OAuth flow state or PKCE verifier.
func SetVerifierCookie(w http.ResponseWriter, cookieName, value string) {
	if cookieName != "" && value != "" {
		http.SetCookie(w, &http.Cookie{
			Name:     cookieName,
			Value:    value,
			Path:     "/",
			HttpOnly: true,
			Secure:   CookieSecure(),
			SameSite: http.SameSiteLaxMode,
			MaxAge:   600, // 10 minutes
		})
	}
}

// SetOAuthFlowCookies binds both the PKCE code_verifier and CSRF state token in short-lived HttpOnly cookies.
func SetOAuthFlowCookies(w http.ResponseWriter, verifierCookie, stateCookie, verifier, state string) {
	SetVerifierCookie(w, verifierCookie, verifier)
	SetVerifierCookie(w, stateCookie, state)
}

// HandleOAuthCompletion encapsulates setting HttpOnly tokens, clearing the PKCE verifier and state cookies,
// and issuing a 302 redirect back to the frontend.
func HandleOAuthCompletion(w http.ResponseWriter, accessToken, refreshToken, verifierCookie, stateCookie string) {
	if accessToken != "" || refreshToken != "" {
		SetAuthCookies(w, accessToken, refreshToken)
	}
	ClearVerifierCookie(w, verifierCookie)
	ClearVerifierCookie(w, stateCookie)
	w.Header().Set("Location", FrontendURL())
	w.WriteHeader(http.StatusFound)
}

// DefaultRedirects returns the built-in convenience redirect routes (e.g. /github/callback).
func DefaultRedirects() []config.RedirectConfig {
	return []config.RedirectConfig{
		{
			Path:   "/github/callback",
			Target: "/github/callback",
		},
	}
}
