package builtins

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestCORSFactory_ForbidsWildcardWithCredentials(t *testing.T) {
	factory := NewCORSFactory("https://app.kr0n.dev")
	_, err := factory(map[string]any{
		"allowed_origins":   []any{"*"},
		"allow_credentials": true,
	})
	if err == nil {
		t.Fatal("expected error when combining allowed_origins '*' with allow_credentials=true")
	}
}

func TestCORSFactory_ExplicitDefaultOriginAndUntrustedRejection(t *testing.T) {
	factory := NewCORSFactory("https://app.kr0n.dev")
	mw, err := factory(map[string]any{"allow_credentials": true})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	h := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// Allowed origin gets CORS + Credentials headers
	reqAllowed := httptest.NewRequest(http.MethodGet, "/api/v1/me", nil)
	reqAllowed.Header.Set("Origin", "https://app.kr0n.dev")
	recAllowed := httptest.NewRecorder()
	h.ServeHTTP(recAllowed, reqAllowed)
	if got := recAllowed.Header().Get("Access-Control-Allow-Origin"); got != "https://app.kr0n.dev" {
		t.Fatalf("expected allowed origin echoed, got %q", got)
	}
	if got := recAllowed.Header().Get("Access-Control-Allow-Credentials"); got != "true" {
		t.Fatalf("expected Allow-Credentials=true, got %q", got)
	}

	// Untrusted origin must NOT be echoed
	reqEvil := httptest.NewRequest(http.MethodGet, "/api/v1/me", nil)
	reqEvil.Header.Set("Origin", "https://evil.example")
	recEvil := httptest.NewRecorder()
	h.ServeHTTP(recEvil, reqEvil)
	if got := recEvil.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Fatalf("untrusted origin must not receive Access-Control-Allow-Origin, got %q", got)
	}
	if got := recEvil.Header().Get("Access-Control-Allow-Credentials"); got != "" {
		t.Fatalf("untrusted origin must not receive Access-Control-Allow-Credentials, got %q", got)
	}
}
