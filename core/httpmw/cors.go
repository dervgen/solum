package httpmw

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

const defaultCORSAllowedMethods = "GET, POST, PUT, PATCH, DELETE, OPTIONS"

// CORSConfig configures explicit allowlist Cross-Origin Resource Sharing (CORS) middleware.
type CORSConfig struct {
	AllowedOrigins   []string
	AllowedMethods   []string
	AllowedHeaders   []string
	ExposedHeaders   []string
	MaxAgeSeconds    int
	AllowCredentials bool
}

// CORSHTTP returns standard net/http middleware enforcing an explicit CORS origin allowlist.
//
// It always adds Vary: Origin (plus Access-Control-Request-Method and
// Access-Control-Request-Headers on preflight requests). Access-Control-Allow-Origin
// is set only when the request Origin matches an explicit entry in AllowedOrigins
// (case-insensitive exact scheme+host match), or "*" when AllowCredentials is false.
// Wildcard "*" entries are ignored when AllowCredentials is true.
// CORS preflight OPTIONS requests complete with 204 No Content.
func CORSHTTP(cfg CORSConfig) func(http.Handler) http.Handler {
	allowedOrigins := make(map[string]struct{}, len(cfg.AllowedOrigins))
	allowWildcard := false
	for _, raw := range cfg.AllowedOrigins {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		if trimmed == "*" {
			if !cfg.AllowCredentials {
				allowWildcard = true
			}
			continue
		}
		if norm, ok := normalizeCORSOrigin(strings.TrimRight(trimmed, "/")); ok {
			allowedOrigins[norm] = struct{}{}
		}
	}

	allowedMethods := joinNonEmptyTrimmed(cfg.AllowedMethods)
	if allowedMethods == "" {
		allowedMethods = defaultCORSAllowedMethods
	}
	allowedHeaders := joinNonEmptyTrimmed(cfg.AllowedHeaders)
	exposedHeaders := joinNonEmptyTrimmed(cfg.ExposedHeaders)
	maxAge := ""
	if cfg.MaxAgeSeconds > 0 {
		maxAge = strconv.Itoa(cfg.MaxAgeSeconds)
	}
	allowCredentials := cfg.AllowCredentials

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			h := w.Header()
			addVaryHeader(h, "Origin")

			if r == nil {
				if next != nil {
					next.ServeHTTP(w, r)
				}
				return
			}

			rawOrigin := strings.TrimSpace(r.Header.Get("Origin"))
			isPreflight := r.Method == http.MethodOptions &&
				(rawOrigin != "" || strings.TrimSpace(r.Header.Get("Access-Control-Request-Method")) != "")
			if isPreflight {
				addVaryHeader(h, "Access-Control-Request-Method")
				addVaryHeader(h, "Access-Control-Request-Headers")
			}

			matchedOrigin := ""
			if rawOrigin != "" {
				if norm, ok := normalizeCORSOrigin(rawOrigin); ok {
					if _, exact := allowedOrigins[norm]; exact {
						matchedOrigin = rawOrigin
					} else if allowWildcard {
						matchedOrigin = "*"
					}
				}
			}

			if matchedOrigin != "" {
				h.Set("Access-Control-Allow-Origin", matchedOrigin)
				if allowCredentials && matchedOrigin != "*" {
					h.Set("Access-Control-Allow-Credentials", "true")
				}
				if isPreflight {
					h.Set("Access-Control-Allow-Methods", allowedMethods)
					if allowedHeaders != "" {
						h.Set("Access-Control-Allow-Headers", allowedHeaders)
					}
					if maxAge != "" {
						h.Set("Access-Control-Max-Age", maxAge)
					}
				} else if exposedHeaders != "" {
					h.Set("Access-Control-Expose-Headers", exposedHeaders)
				}
			}

			if isPreflight {
				w.WriteHeader(http.StatusNoContent)
				return
			}
			if next != nil {
				next.ServeHTTP(w, r)
			}
		})
	}
}

func normalizeCORSOrigin(raw string) (string, bool) {
	if raw == "" || strings.ContainsAny(raw, " \t\r\n?#") {
		return "", false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" || u.User != nil ||
		u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.ForceQuery {
		return "", false
	}
	canonical := strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host)
	if !strings.EqualFold(raw, canonical) {
		return "", false
	}
	return canonical, true
}

func addVaryHeader(h http.Header, value string) {
	for _, existing := range h.Values("Vary") {
		for _, part := range strings.Split(existing, ",") {
			if strings.EqualFold(strings.TrimSpace(part), value) {
				return
			}
		}
	}
	h.Add("Vary", value)
}

func joinNonEmptyTrimmed(values []string) string {
	if len(values) == 0 {
		return ""
	}
	cleaned := make([]string, 0, len(values))
	for _, v := range values {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			cleaned = append(cleaned, trimmed)
		}
	}
	return strings.Join(cleaned, ", ")
}
