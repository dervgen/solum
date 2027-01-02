package netguard

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"testing"
)

func TestBlockExternalToInternalRedirectDNSBypass(t *testing.T) {
	t.Parallel()

	policy := Policy{
		AllowPrivate:                    true,
		MaxRedirects:                    5,
		BlockExternalToInternalRedirect: true,
		StripAuthOnCrossHostRedirect:    true,
	}
	check := CheckRedirect(policy)

	prevReq, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://public.example/start", http.NoBody)
	if err != nil {
		t.Fatalf("new prev req: %v", err)
	}
	nextReq, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://rebind-internal.example/secret", http.NoBody)
	if err != nil {
		t.Fatalf("new next req: %v", err)
	}
	nextReq.Header.Set("Authorization", "Bearer tok")
	nextReq.Header.Set("Cookie", "sid=123")
	nextReq.Header.Set("Proxy-Authorization", "Basic abc")
	nextReq.Header.Set("X-Api-Key", "k123")

	if err := check(nextReq, []*http.Request{prevReq}); err != nil {
		t.Fatalf("check redirect unexpectedly failed: %v", err)
	}
	for _, h := range []string{"Authorization", "Cookie", "Proxy-Authorization", "X-Api-Key"} {
		if got := nextReq.Header.Get(h); got != "" {
			t.Fatalf("expected header %s stripped on cross-host redirect, got %q", h, got)
		}
	}

	// Simulate DNS resolving rebind-internal.example to RFC1918 10.0.0.5:
	// SafeDialContextWithLookup MUST enforce strict Policy{} because CheckRedirect marked external origin.
	dial := SafeDialContextWithLookup(nil, policy, func(_ context.Context, _, host string) ([]netip.Addr, error) {
		if host == "rebind-internal.example" {
			return []netip.Addr{netip.MustParseAddr("10.0.0.5")}, nil
		}
		return nil, errors.New("unexpected lookup")
	})
	conn, err := dial(nextReq.Context(), "tcp", "rebind-internal.example:443")
	if err == nil {
		_ = conn.Close()
		t.Fatal("expected external->internal DNS redirect pivot to be blocked")
	}
	if !errors.Is(err, ErrBlocked) {
		t.Fatalf("expected ErrBlocked, got %v", err)
	}
}

func TestMatchesAllowedEndpointDefaultPortNormalization(t *testing.T) {
	t.Parallel()

	p := Policy{AllowEndpoints: []string{"https://internal.local/api"}}
	if err := ValidateURL("https://internal.local:443/v1", p); err != nil {
		t.Fatalf("expected default port 443 to match AllowEndpoints, got %v", err)
	}
	u, _ := url.Parse("https://internal.local:443/v1")
	if u == nil {
		t.Fatal("url parse failed")
	}
}
