package netguard

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"testing"
)

func TestIsDisallowedAddr_UnionCIDRs(t *testing.T) {
	blocked := []string{
		"127.0.0.1",
		"10.0.0.1",
		"172.16.0.1",
		"192.168.1.1",
		"169.254.169.254",
		"100.100.100.200", // Alibaba Cloud metadata
		"100.64.0.4",      // CGNAT / Headscale mesh
		"0.0.0.1",
		"192.0.2.1",
		"198.51.100.1",
		"203.0.113.1",
		"240.0.0.1",
		"255.255.255.255",
		"::1",
		"fd00:ec2::254",
		"64:ff9b::169.254.169.254",
		"64:ff9b:1::10.0.0.1",
		"::ffff:169.254.169.254",
		"::ffff:0:169.254.169.254",
		"2001::1",
		"2002:a9fe:a9fe::1",
		"100::1",
		"2001:db8::1",
		"fec0::1",
		"fe80::1",
	}
	for _, raw := range blocked {
		addr := netip.MustParseAddr(raw)
		if !IsDisallowedAddr(addr, Policy{}) {
			t.Errorf("expected %s to be blocked under strict policy", raw)
		}
	}

	// Metadata CIDRs remain blocked even when AllowPrivate=true.
	alwaysBlocked := []string{
		"169.254.169.254",
		"100.100.100.200",
		"fd00:ec2::254",
		"64:ff9b::169.254.169.254",
		"::ffff:0:169.254.169.254",
	}
	for _, raw := range alwaysBlocked {
		addr := netip.MustParseAddr(raw)
		if !IsDisallowedAddr(addr, Policy{AllowPrivate: true}) {
			t.Errorf("expected metadata/special %s to remain blocked even with AllowPrivate=true", raw)
		}
	}

	// Public IPs allowed.
	for _, raw := range []string{"1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"} {
		addr := netip.MustParseAddr(raw)
		if IsDisallowedAddr(addr, Policy{}) {
			t.Errorf("expected public IP %s to be allowed", raw)
		}
	}

	// Explicit AllowCIDRs permits private LAN while still blocking metadata.
	lanPolicy := Policy{AllowCIDRs: []netip.Prefix{netip.MustParsePrefix("10.20.0.0/16")}}
	if IsDisallowedAddr(netip.MustParseAddr("10.20.1.5"), lanPolicy) {
		t.Error("expected 10.20.1.5 to be permitted by AllowCIDRs")
	}
	if !IsDisallowedAddr(netip.MustParseAddr("100.100.100.200"), lanPolicy) {
		t.Error("expected Alibaba metadata to stay blocked despite AllowCIDRs")
	}
}

func TestValidateURLAndNonCanonicalHosts(t *testing.T) {
	badURLs := []string{
		"",
		"file:///etc/passwd",
		"http://localhost:8080/",
		"https://foo.internal/api",
		"https://printer.local/",
		"http://0x7f000001/",
		"http://2130706433/",
		"http://127.1/",
		"http://100.100.100.200/latest/meta-data/",
		"http://metadata.google.internal/computeMetadata/v1/",
		"http://[fe80::1%25eth0]/",
	}
	for _, raw := range badURLs {
		if err := ValidateURL(raw, Policy{}); err == nil {
			t.Errorf("expected ValidateURL(%q) to fail", raw)
		}
	}

	if err := ValidateURL("https://example.com/path", Policy{}); err != nil {
		t.Fatalf("expected public https URL to pass, got %v", err)
	}

	// Explicit AllowEndpoints allows local MinIO while still blocking metadata.
	epPolicy := Policy{AllowEndpoints: []string{"http://127.0.0.1:9000"}}
	if err := ValidateURL("http://127.0.0.1:9000/bucket/obj", epPolicy); err != nil {
		t.Fatalf("expected allowlisted endpoint to pass, got %v", err)
	}
	if err := ValidateURL("http://100.100.100.200/latest", Policy{AllowEndpoints: []string{"http://100.100.100.200"}}); err == nil {
		t.Fatal("expected metadata IP to fail even if listed in AllowEndpoints")
	}
}

func TestSafeDialContextWithLookup_DNSRebindingBlocked(t *testing.T) {
	dial := SafeDialContextWithLookup(nil, Policy{}, func(_ context.Context, _, _ string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("100.100.100.200")}, nil
	})
	_, err := dial(context.Background(), "tcp", "rebind.example.com:80")
	if !errors.Is(err, ErrBlocked) {
		t.Fatalf("expected ErrBlocked on DNS rebind to Alibaba metadata, got %v", err)
	}
}

func TestCheckRedirect_DowngradeAndPivotBlocked(t *testing.T) {
	fn := CheckRedirect(Policy{
		AllowPrivate:                    true,
		BlockExternalToInternalRedirect: true,
		MaxRedirects:                    5,
	})
	prevReq := &http.Request{URL: mustParseURL(t, "https://example.com/start")}
	downReq := &http.Request{URL: mustParseURL(t, "http://example.com/next")}
	if err := fn(downReq, []*http.Request{prevReq}); !errors.Is(err, ErrBlocked) {
		t.Fatalf("expected HTTPS->HTTP downgrade blocked, got %v", err)
	}
	pivotReq := &http.Request{URL: mustParseURL(t, "https://10.0.0.5/admin")}
	if err := fn(pivotReq, []*http.Request{prevReq}); !errors.Is(err, ErrBlocked) {
		t.Fatalf("expected external->internal redirect pivot blocked, got %v", err)
	}
}

func TestRedactURL(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want string
	}{
		{
			name: "empty and whitespace",
			raw:  "   \t\n  ",
			want: "",
		},
		{
			name: "presigned URL with userinfo query and fragment",
			raw:  "  https://user:secret@s3.example.com/bucket/key?X-Amz-Signature=deadbeef#frag  ",
			want: "https://s3.example.com/bucket/key?<redacted>",
		},
		{
			name: "valid URL without query",
			raw:  "https://user:secret@s3.example.com/bucket/key#frag",
			want: "https://s3.example.com/bucket/key",
		},
		{
			name: "valid URL with empty trailing query",
			raw:  "https://s3.example.com/bucket/key?",
			want: "https://s3.example.com/bucket/key",
		},
		{
			name: "unparseable URL with userinfo path query and fragment",
			raw:  "  https://user:pass@host:badport/path?token=secret#frag  ",
			want: "https://host:badport/path?<redacted>",
		},
		{
			name: "unparseable URL with userinfo no path",
			raw:  "https://user:pass@host:badport?query=secret#frag",
			want: "https://host:badport?<redacted>",
		},
		{
			name: "unparseable URL with userinfo and fragment only",
			raw:  "https://user:pass@host:badport#frag",
			want: "https://host:badport",
		},
		{
			name: "unparseable URL missing scheme",
			raw:  "://user:pass@host:badport?query=secret#frag",
			want: "://host:badport?<redacted>",
		},
		{
			name: "unparseable URL with control character",
			raw:  "https://user:pass@host/path\x7f?token=secret#frag",
			want: "https://host/path\x7f?<redacted>",
		},
		{
			name: "unparseable URL without scheme separator",
			raw:  "1user:pass@host:badport?query=secret#frag",
			want: "host:badport?<redacted>",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := RedactURL(tc.raw)
			if strings.Contains(got, "secret") || strings.Contains(got, "pass") || strings.Contains(got, "deadbeef") || strings.Contains(got, "frag") {
				t.Fatalf("RedactURL(%q) leaked sensitive data: %q", tc.raw, got)
			}
			if got != tc.want {
				t.Fatalf("RedactURL(%q) = %q, want %q", tc.raw, got, tc.want)
			}
		})
	}
}

func mustParseURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("parse url %q: %v", raw, err)
	}
	return u
}

func TestPlan0435_NetguardPoliciesAndIMDSInvariants(t *testing.T) {
	// Subdomain of metadata.goog must always be blocked even with AllowPrivate/AllowLoopback.
	for _, host := range []string{"sub.metadata.goog", "metadata.goog", "100.100.100.200", "fd00:ec2::254"} {
		for _, pol := range []Policy{
			{},
			{AllowPrivate: true},
			{AllowLoopback: true},
			{AllowRFC1918: true},
			{PinnedLoopbackHostPorts: []string{"127.0.0.1:9000"}},
		} {
			if err := ValidateHostWithPolicy(host, pol); !errors.Is(err, ErrBlocked) {
				t.Errorf("host %q must be ErrBlocked under %+v, got %v", host, pol, err)
			}
		}
	}

	// AllowLoopback permits 127.0.0.1 & localhost, still blocks RFC1918 and IMDS.
	lbPol := Policy{AllowLoopback: true}
	if err := ValidateURL("http://127.0.0.1:8080/healthz", lbPol); err != nil {
		t.Fatalf("expected loopback allowed: %v", err)
	}
	if err := ValidateURL("http://localhost:8080/healthz", lbPol); err != nil {
		t.Fatalf("expected localhost allowed: %v", err)
	}
	if err := ValidateURL("http://10.0.0.1/secret", lbPol); !errors.Is(err, ErrBlocked) {
		t.Fatalf("expected RFC1918 blocked under AllowLoopback, got %v", err)
	}

	// AllowRFC1918 permits 10.0.0.1, still blocks loopback & IMDS.
	rfcPol := Policy{AllowRFC1918: true}
	if err := ValidateURL("http://10.0.0.1:8080/api", rfcPol); err != nil {
		t.Fatalf("expected RFC1918 allowed: %v", err)
	}
	if err := ValidateURL("http://127.0.0.1:8080/api", rfcPol); !errors.Is(err, ErrBlocked) {
		t.Fatalf("expected loopback blocked under AllowRFC1918, got %v", err)
	}

	// ResolvePinnedLoopbackHostPort accepts explicit loopback literals and rejects hostnames/non-loopback.
	if hp, ok := ResolvePinnedLoopbackHostPort("http://127.0.0.1:9000/bucket"); !ok || hp != "127.0.0.1:9000" {
		t.Fatalf("unexpected ResolvePinnedLoopbackHostPort result: %q %v", hp, ok)
	}
	if _, ok := ResolvePinnedLoopbackHostPort("http://localhost:9000/bucket"); ok {
		t.Fatal("expected localhost hostname rejected by ResolvePinnedLoopbackHostPort")
	}
	if _, ok := ResolvePinnedLoopbackHostPort("http://169.254.169.254:80/latest"); ok {
		t.Fatal("expected IMDS rejected by ResolvePinnedLoopbackHostPort")
	}

	// PinnedLoopbackHostPorts permits exact match and rejects other loopback ports.
	pinPol := Policy{PinnedLoopbackHostPorts: []string{"127.0.0.1:9000"}}
	if err := ValidateURL("http://127.0.0.1:9000/obj", pinPol); err != nil {
		t.Fatalf("expected pinned loopback allowed: %v", err)
	}
	if err := ValidateURL("http://127.0.0.1:9001/obj", pinPol); !errors.Is(err, ErrBlocked) {
		t.Fatalf("expected unpinned loopback port blocked, got %v", err)
	}

	// StripAuthOnCrossHostRedirect removes Authorization on cross-host redirect.
	redir := CheckRedirect(Policy{MaxRedirects: 3, StripAuthOnCrossHostRedirect: true})
	prevReq := &http.Request{URL: mustParseURL(t, "https://assets.example.com/a")}
	nextReq := &http.Request{
		URL:    mustParseURL(t, "https://cdn.other.example.com/b"),
		Header: http.Header{"Authorization": []string{"Bearer top-secret"}},
	}
	if err := redir(nextReq, []*http.Request{prevReq}); err != nil {
		t.Fatalf("unexpected redirect error: %v", err)
	}
	if got := nextReq.Header.Get("Authorization"); got != "" {
		t.Fatalf("expected Authorization stripped on cross-host redirect, got %q", got)
	}
}
