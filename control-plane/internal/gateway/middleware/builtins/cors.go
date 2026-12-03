package builtins

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/skxm03/kr0n-backend/control-plane/internal/gateway/middleware"
	"github.com/skxm03/kr0n-backend/control-plane/internal/gateway/oauth"
)

// NewCORSFactory creates a MiddlewareFactory for Cross-Origin Resource Sharing.
// When allowed_origins is not specified in middleware config, it defaults to defaultOrigins
// (or [oauth.FrontendURL()] if none are supplied). Wildcard "*" with allow_credentials=true
// is rejected at build time to prevent credentialed cross-origin exfiltration.
func NewCORSFactory(defaultOrigins ...string) middleware.MiddlewareFactory {
	var cleanedDefaults []string
	for _, o := range defaultOrigins {
		if trimmed := strings.TrimRight(strings.TrimSpace(o), "/"); trimmed != "" {
			cleanedDefaults = append(cleanedDefaults, trimmed)
		}
	}

	return func(cfg map[string]any) (middleware.Middleware, error) {
		var allowedOrigins []string
		if len(cleanedDefaults) > 0 {
			allowedOrigins = append(allowedOrigins, cleanedDefaults...)
		} else {
			allowedOrigins = []string{oauth.FrontendURL()}
		}
		allowedMethods := []string{"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"}
		allowedHeaders := []string{"Authorization", "Content-Type", "X-Request-ID", "X-Refresh-Token"}
		exposedHeaders := []string{"X-Request-ID", "RateLimit-Limit", "RateLimit-Remaining", "Retry-After"}
		allowCredentials := true
		maxAgeSec := 86400

		if cfg != nil {
			if origins, ok := cfg["allowed_origins"].([]any); ok {
				allowedOrigins = nil
				for _, o := range origins {
					if s, ok := o.(string); ok {
						if trimmed := strings.TrimRight(strings.TrimSpace(s), "/"); trimmed != "" {
							allowedOrigins = append(allowedOrigins, trimmed)
						}
					}
				}
			}
			if methods, ok := cfg["allowed_methods"].([]any); ok {
				allowedMethods = nil
				for _, m := range methods {
					if s, ok := m.(string); ok {
						allowedMethods = append(allowedMethods, strings.ToUpper(strings.TrimSpace(s)))
					}
				}
			}
			if headers, ok := cfg["allowed_headers"].([]any); ok {
				allowedHeaders = nil
				for _, h := range headers {
					if s, ok := h.(string); ok {
						allowedHeaders = append(allowedHeaders, strings.TrimSpace(s))
					}
				}
			}
			if creds, ok := cfg["allow_credentials"].(bool); ok {
				allowCredentials = creds
			}
			if age, ok := cfg["max_age"].(int); ok && age > 0 {
				maxAgeSec = age
			}
		}

		hasWildcard := false
		originsMap := make(map[string]bool, len(allowedOrigins))
		for _, o := range allowedOrigins {
			if o == "*" {
				hasWildcard = true
			}
			originsMap[strings.ToLower(o)] = true
		}
		if hasWildcard && allowCredentials {
			return nil, errors.New("cors: wildcard allowed_origins '*' cannot be combined with allow_credentials=true")
		}

		methodsStr := strings.Join(allowedMethods, ", ")
		headersStr := strings.Join(allowedHeaders, ", ")
		exposedStr := strings.Join(exposedHeaders, ", ")
		maxAgeStr := strconv.Itoa(maxAgeSec)
		allowAllOrigins := hasWildcard && !allowCredentials

		return func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				origin := r.Header.Get("Origin")
				if origin == "" {
					next.ServeHTTP(w, r)
					return
				}

				matchedOrigin := ""
				if allowAllOrigins {
					matchedOrigin = "*"
				} else if originsMap[strings.ToLower(strings.TrimRight(origin, "/"))] {
					matchedOrigin = origin
				}

				if matchedOrigin != "" {
					w.Header().Set("Access-Control-Allow-Origin", matchedOrigin)
					w.Header().Set("Vary", "Origin")
					if allowCredentials {
						w.Header().Set("Access-Control-Allow-Credentials", "true")
					}
					if len(exposedHeaders) > 0 {
						w.Header().Set("Access-Control-Expose-Headers", exposedStr)
					}
				}

				if r.Method == http.MethodOptions {
					if matchedOrigin != "" {
						w.Header().Set("Access-Control-Allow-Methods", methodsStr)
						w.Header().Set("Access-Control-Allow-Headers", headersStr)
						w.Header().Set("Access-Control-Max-Age", maxAgeStr)
					}
					w.WriteHeader(http.StatusNoContent)
					return
				}

				next.ServeHTTP(w, r)
			})
		}, nil
	}
}
