package tenant

import "testing"

func TestResolveOrgIDFailsClosedOnMalformedOrgHeader(t *testing.T) {
	t.Parallel()

	org, legacy := ResolveOrgID("bad\norg", "legacy-org")
	if org != "" || legacy {
		t.Fatalf("expected malformed X-Org-ID to fail closed without falling back to X-Tenant-ID, got (%q, %v)", org, legacy)
	}
}
