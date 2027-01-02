package tenant

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestFromHeader_CanonicalAndLegacyPrecedence(t *testing.T) {
	h := http.Header{}
	h.Set(HeaderOrgID, "org_primary")
	h.Set(HeaderLegacyTenantID, "org_legacy")
	h.Set(HeaderWorkspaceID, "ws_123")
	h.Set(HeaderUserID, "usr_456")

	s := FromHeader(h)
	if s.OrgID != "org_primary" || s.UsedLegacyTenantHeader {
		t.Fatalf("expected X-Org-ID to take precedence over X-Tenant-ID, got %+v", s)
	}
	if s.WorkspaceID != "ws_123" || s.UserID != "usr_456" || s.Empty() {
		t.Fatalf("unexpected scope fields: %+v", s)
	}

	hLegacy := http.Header{}
	hLegacy.Set(HeaderLegacyTenantID, "tenant_fallback")
	sLegacy := FromHeader(hLegacy)
	if sLegacy.OrgID != "tenant_fallback" || !sLegacy.UsedLegacyTenantHeader {
		t.Fatalf("expected X-Tenant-ID fallback with UsedLegacyTenantHeader=true, got %+v", sLegacy)
	}
}

func TestSanitizeIdentifier_RejectsControlAndOversized(t *testing.T) {
	bad := []string{
		"",
		"   ",
		"org\r\nX-Injected: 1",
		"org with space",
		strings.Repeat("a", maxIdentifierLen+1),
	}
	for _, raw := range bad {
		if got := SanitizeIdentifier(raw); got != "" {
			t.Errorf("expected %q to be rejected, got %q", raw, got)
		}
	}
	if got := SanitizeIdentifier("  org-01_a.b  "); got != "org-01_a.b" {
		t.Errorf("unexpected valid sanitize result: %q", got)
	}
}

func TestMiddlewareHTTP_ContextPropagation(t *testing.T) {
	if _, ok := FromContext(context.TODO()); ok {
		t.Fatal("expected empty context to return ok=false")
	}
	var got Scope
	var found bool
	h := MiddlewareHTTP(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		got, found = FromContext(r.Context())
	}))
	req := httptest.NewRequest(http.MethodGet, "/test", http.NoBody)
	req.Header.Set(HeaderOrgID, "org_ctx")
	req.Header.Set(HeaderUserID, "usr_ctx")
	h.ServeHTTP(httptest.NewRecorder(), req)
	if !found || got.OrgID != "org_ctx" || got.UserID != "usr_ctx" {
		t.Fatalf("unexpected context scope: found=%v scope=%+v", found, got)
	}
}
