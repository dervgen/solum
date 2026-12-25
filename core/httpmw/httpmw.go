// Package httpmw provides zero-dependency standard net/http middleware for
// request ID correlation, hardened security headers, and request body limits.
package httpmw

import (
	"context"
	"crypto/rand"
	"fmt"
	"net/http"
	"strings"
	"time"

	solumerrors "github.com/dervgen/solum/core/errors"
)

const (
	// RequestIDHeader is the HTTP header carrying the request correlation ID.
	RequestIDHeader = "X-Request-ID"
	// RequestIDContextKey is the string key name used by web frameworks.
	RequestIDContextKey = "request_id"

	maxRequestIDLen          = 128
	defaultFrameOptions      = "DENY"
	defaultReferrerPolicy    = "strict-origin-when-cross-origin"
	defaultPermissionsPolicy = "geolocation=(), microphone=(), camera=()"
	defaultHSTS              = "max-age=31536000; includeSubDomains"
)

type requestIDCtxKey struct{}

// SanitizeRequestID validates raw against strict ASCII identifier rules:
// 1..128 characters drawn exclusively from [a-zA-Z0-9\-_.].
func SanitizeRequestID(raw string) string {
	if raw == "" || len(raw) > maxRequestIDLen {
		return ""
	}
	for i := range len(raw) {
		ch := raw[i]
		isAlphaNum := (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9')
		if !isAlphaNum && ch != '-' && ch != '_' && ch != '.' {
			return ""
		}
	}
	return raw
}

// NewRequestID generates an RFC 4122 version 4 UUID string using crypto/rand.
func NewRequestID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("req-%d", time.Now().UnixNano())
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// ResolveRequestID returns SanitizeRequestID(raw) if valid, or generates a fresh UUIDv4.
func ResolveRequestID(raw string) string {
	if clean := SanitizeRequestID(raw); clean != "" {
		return clean
	}
	return NewRequestID()
}

// WithRequestID returns a child context carrying id.
func WithRequestID(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, requestIDCtxKey{}, id)
}

// RequestIDFromContext retrieves the request ID stored by RequestIDHTTP or WithRequestID.
func RequestIDFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	if v, ok := ctx.Value(requestIDCtxKey{}).(string); ok {
		return v
	}
	return ""
}

// RequestIDHTTP wraps a standard net/http Handler with strict X-Request-ID
// sanitization/generation, response echoing, and request context attachment.
func RequestIDHTTP(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := ResolveRequestID(r.Header.Get(RequestIDHeader))
		w.Header().Set(RequestIDHeader, id)
		if next != nil {
			next.ServeHTTP(w, r.WithContext(WithRequestID(r.Context(), id)))
		}
	})
}

// SecurityHeadersOptions configures HTTP security response headers.
type SecurityHeadersOptions struct {
	ContentSecurityPolicy     string
	FrameOptions              string
	ReferrerPolicy            string
	PermissionsPolicy         string
	CrossOriginOpenerPolicy   string
	CrossOriginEmbedderPolicy string
	HSTS                      string
	DisableHSTS               bool
}

func (o SecurityHeadersOptions) withDefaults() SecurityHeadersOptions {
	if o.FrameOptions == "" {
		o.FrameOptions = defaultFrameOptions
	}
	if o.ReferrerPolicy == "" {
		o.ReferrerPolicy = defaultReferrerPolicy
	}
	if o.PermissionsPolicy == "" {
		o.PermissionsPolicy = defaultPermissionsPolicy
	}
	if o.HSTS == "" {
		o.HSTS = defaultHSTS
	}
	return o
}

// ApplySecurityHeaders writes hardened security headers directly to w.
func ApplySecurityHeaders(w http.ResponseWriter, r *http.Request, opts SecurityHeadersOptions) {
	resolved := opts.withDefaults()
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", resolved.FrameOptions)
	h.Set("Referrer-Policy", resolved.ReferrerPolicy)
	h.Set("Permissions-Policy", resolved.PermissionsPolicy)
	if resolved.ContentSecurityPolicy != "" {
		h.Set("Content-Security-Policy", resolved.ContentSecurityPolicy)
	}
	if resolved.CrossOriginOpenerPolicy != "" {
		h.Set("Cross-Origin-Opener-Policy", resolved.CrossOriginOpenerPolicy)
	}
	if resolved.CrossOriginEmbedderPolicy != "" {
		h.Set("Cross-Origin-Embedder-Policy", resolved.CrossOriginEmbedderPolicy)
	}
	if !resolved.DisableHSTS && r != nil &&
		(r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")) {
		h.Set("Strict-Transport-Security", resolved.HSTS)
	}
}

// SecurityHeadersHTTP wraps a standard net/http Handler with hardened security headers.
func SecurityHeadersHTTP(next http.Handler, opts SecurityHeadersOptions) http.Handler {
	resolved := opts.withDefaults()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ApplySecurityHeaders(w, r, resolved)
		if next != nil {
			next.ServeHTTP(w, r)
		}
	})
}

// MaxBodyBytesHTTP wraps a standard net/http Handler with a route-aware request
// body size limit (rejecting oversized Content-Length with 413 and wrapping
// r.Body with http.MaxBytesReader).
func MaxBodyBytesHTTP(next http.Handler, defaultLimit int64, exemptPathMatcher func(path string) bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if defaultLimit <= 0 || r == nil {
			if next != nil {
				next.ServeHTTP(w, r)
			}
			return
		}
		if exemptPathMatcher != nil && r.URL != nil && exemptPathMatcher(r.URL.Path) {
			if next != nil {
				next.ServeHTTP(w, r)
			}
			return
		}
		if r.ContentLength > defaultLimit {
			solumerrors.WriteCodeHTTP(w, http.StatusRequestEntityTooLarge, solumerrors.ECBadRequest, "request body too large", nil, "")
			return
		}
		if r.Body != nil {
			r.Body = http.MaxBytesReader(w, r.Body, defaultLimit)
		}
		if next != nil {
			next.ServeHTTP(w, r)
		}
	})
}
