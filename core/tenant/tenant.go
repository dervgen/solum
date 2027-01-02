// Package tenant provides canonical zero-dependency multi-tenant HTTP header
// resolution and context propagation across DervGen Go services.
//
// Canonical headers:
//   - X-Org-ID       (primary organization / tenant identifier)
//   - X-Workspace-ID (workspace scope within an organization)
//   - X-User-ID      (acting user / principal identifier)
//
// Backward compatibility:
//   - X-Tenant-ID is accepted as a read-only fallback when X-Org-ID is absent,
//     setting Scope.UsedLegacyTenantHeader = true so callers can emit metrics
//     or deprecation headers without breaking legacy clients.
package tenant

import (
	"context"
	"net/http"
	"strings"
)

const (
	// HeaderOrgID is the canonical organization/tenant HTTP header.
	HeaderOrgID = "X-Org-ID"
	// HeaderWorkspaceID is the canonical workspace HTTP header.
	HeaderWorkspaceID = "X-Workspace-ID"
	// HeaderUserID is the canonical user/principal HTTP header.
	HeaderUserID = "X-User-ID"
	// HeaderLegacyTenantID is the deprecated read-only alias for HeaderOrgID.
	HeaderLegacyTenantID = "X-Tenant-ID"

	maxIdentifierLen = 128
)

type scopeCtxKey struct{}

// Scope captures canonical multi-tenant identifiers resolved from an HTTP request.
type Scope struct {
	OrgID                  string
	WorkspaceID            string
	UserID                 string
	UsedLegacyTenantHeader bool
}

// Empty reports whether all canonical tenant identifiers in s are empty.
func (s Scope) Empty() bool {
	return s.OrgID == "" && s.WorkspaceID == "" && s.UserID == ""
}

// SanitizeIdentifier trims whitespace and rejects empty, overly long, or
// control/whitespace-containing identifiers to prevent header injection.
func SanitizeIdentifier(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || len(trimmed) > maxIdentifierLen {
		return ""
	}
	for i := range len(trimmed) {
		ch := trimmed[i]
		if ch <= 0x20 || ch >= 0x7f {
			return ""
		}
	}
	return trimmed
}

// ResolveOrgID resolves the canonical organization ID from X-Org-ID, falling
// back to the deprecated X-Tenant-ID alias only when X-Org-ID is absent.
// If X-Org-ID is explicitly provided (non-empty after trimming) but fails
// identifier sanitization, ResolveOrgID fails closed and does not fall back to
// X-Tenant-ID.
// The second return value reports whether the legacy X-Tenant-ID fallback was used.
func ResolveOrgID(orgHeader, legacyTenantHeader string) (string, bool) {
	if strings.TrimSpace(orgHeader) != "" {
		return SanitizeIdentifier(orgHeader), false
	}
	if legacy := SanitizeIdentifier(legacyTenantHeader); legacy != "" {
		return legacy, true
	}
	return "", false
}

// FromHeader extracts canonical multi-tenant Scope from h.
func FromHeader(h http.Header) Scope {
	if h == nil {
		return Scope{}
	}
	orgID, usedLegacy := ResolveOrgID(h.Get(HeaderOrgID), h.Get(HeaderLegacyTenantID))
	return Scope{
		OrgID:                  orgID,
		WorkspaceID:            SanitizeIdentifier(h.Get(HeaderWorkspaceID)),
		UserID:                 SanitizeIdentifier(h.Get(HeaderUserID)),
		UsedLegacyTenantHeader: usedLegacy,
	}
}

// FromRequest extracts canonical multi-tenant Scope from r.
func FromRequest(r *http.Request) Scope {
	if r == nil {
		return Scope{}
	}
	return FromHeader(r.Header)
}

// WithContext returns a child context carrying s.
func WithContext(ctx context.Context, s Scope) context.Context {
	return context.WithValue(ctx, scopeCtxKey{}, s)
}

// FromContext retrieves the Scope stored in ctx by WithContext or MiddlewareHTTP.
func FromContext(ctx context.Context) (Scope, bool) {
	if ctx == nil {
		return Scope{}, false
	}
	s, ok := ctx.Value(scopeCtxKey{}).(Scope)
	return s, ok
}

// MiddlewareHTTP wraps next to resolve canonical multi-tenant headers into the
// request context.
func MiddlewareHTTP(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s := FromRequest(r)
		if next != nil {
			next.ServeHTTP(w, r.WithContext(WithContext(r.Context(), s)))
		}
	})
}
