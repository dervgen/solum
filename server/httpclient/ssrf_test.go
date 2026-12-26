package httpclient

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"
)

func TestValidateExternalURL(t *testing.T) {
	blocked := []string{
		"",
		"ftp://example.com/file",
		"file:///etc/passwd",
		"http:///missing-host",
		"http://localhost/admin",
		"http://sub.localhost:8080/x",
		"http://metadata.google.internal/computeMetadata/v1/",
		"http://127.0.0.1/secret",
		"http://[::1]/secret",
		"http://10.0.0.1/internal",
		"http://172.16.0.1/internal",
		"http://192.168.1.1/router",
		"http://100.64.0.10:8080/mesh",
		"http://169.254.169.254/latest/meta-data/",
		"http://[fe80::1]/link-local",
		"http://[fc00::1]/ula",
		"http://0.0.0.0/",
		"http://[::]/",
		"http://224.0.0.1/",
		"http://[ff02::1]/",
		"http://[::ffff:127.0.0.1]/mapped-loopback",
		"http://[::ffff:169.254.169.254]/mapped-metadata",
		"http://[::ffff:1.1.1.1]/mapped-v4",
		"http://[64:ff9b::169.254.169.254]/nat64-metadata",
		"http://[64:ff9b::127.0.0.1]/nat64-loopback",
		"http://[64:ff9b:1::10.0.0.1]/nat64-local",
	}

	for _, raw := range blocked {
		if err := ValidateExternalURL(raw, false); err == nil {
			t.Errorf("ValidateExternalURL(%q, false) = nil, want error", raw)
		}
	}

	allowed := []string{
		"https://example.com/webhook",
		"http://1.1.1.1/health",
		"https://93.184.216.34:443/path",
		"https://[2606:2800:220:1:248:1893:25c8:1946]/",
	}
	for _, raw := range allowed {
		if err := ValidateExternalURL(raw, false); err != nil {
			t.Errorf("ValidateExternalURL(%q, false) = %v, want nil", raw, err)
		}
	}

	// allowPrivate permits loopback and private IPs, while still rejecting bad schemes.
	if err := ValidateExternalURL("http://127.0.0.1:8080/local", true); err != nil {
		t.Fatalf("expected allowPrivate=true to permit loopback, got %v", err)
	}
	if err := ValidateExternalURL("file:///etc/passwd", true); !errors.Is(err, ErrInvalidURL) {
		t.Fatalf("expected ErrInvalidURL for file:// even with allowPrivate=true, got %v", err)
	}
}

func TestNewSSRFSafeDialContext_BlocksPrivateAndDNSRebind(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	// 1. Direct loopback dial blocked when allowPrivate=false.
	dialBlocked := NewSSRFSafeDialContext(&net.Dialer{Timeout: time.Second}, false)
	conn, err := dialBlocked(context.Background(), "tcp", srv.Listener.Addr().String())
	if conn != nil {
		_ = conn.Close()
	}
	if !errors.Is(err, ErrSSRFBlocked) {
		t.Fatalf("expected ErrSSRFBlocked for loopback dial, got %v", err)
	}

	// 2. Direct loopback dial allowed when allowPrivate=true.
	dialAllowed := NewSSRFSafeDialContext(&net.Dialer{Timeout: time.Second}, true)
	conn, err = dialAllowed(context.Background(), "tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatalf("expected allowPrivate=true to dial loopback, got %v", err)
	}
	_ = conn.Close()

	// 3. Domain resolving to blocked IPs (CGNAT, NAT64, metadata, dual-homed with private IP) fails closed.
	blockedResolutions := []struct {
		name string
		ips  []netip.Addr
	}{
		{"cgnat", []netip.Addr{netip.MustParseAddr("100.64.0.10")}},
		{"metadata", []netip.Addr{netip.MustParseAddr("169.254.169.254")}},
		{"nat64", []netip.Addr{netip.MustParseAddr("64:ff9b::169.254.169.254")}},
		{"v4mapped", []netip.Addr{netip.MustParseAddr("::ffff:10.0.0.1")}},
		{"dual_homed_private", []netip.Addr{netip.MustParseAddr("93.184.216.34"), netip.MustParseAddr("127.0.0.1")}},
	}
	for _, tc := range blockedResolutions {
		t.Run(tc.name, func(t *testing.T) {
			dial := newSSRFSafeDialContextWithResolver(&net.Dialer{Timeout: time.Second}, false,
				func(_ context.Context, _, _ string) ([]netip.Addr, error) {
					return tc.ips, nil
				},
			)
			c, dialErr := dial(context.Background(), "tcp", "rebind.example.com:80")
			if c != nil {
				_ = c.Close()
			}
			if !errors.Is(dialErr, ErrSSRFBlocked) {
				t.Fatalf("%s: expected ErrSSRFBlocked, got %v", tc.name, dialErr)
			}
		})
	}

	// 4. DNS-rebind protection: resolver is queried once and the validated IP is dialed directly.
	var lookups int
	hostPort := srv.Listener.Addr().String()
	host, port, err := net.SplitHostPort(hostPort)
	if err != nil {
		t.Fatalf("SplitHostPort: %v", err)
	}
	resolvedAddr := netip.MustParseAddr(host)
	dialOnce := newSSRFSafeDialContextWithResolver(&net.Dialer{Timeout: time.Second}, true,
		func(_ context.Context, _, _ string) ([]netip.Addr, error) {
			lookups++
			return []netip.Addr{resolvedAddr}, nil
		},
	)
	conn, err = dialOnce(context.Background(), "tcp", net.JoinHostPort("rebind.example.com", port))
	if err != nil {
		t.Fatalf("dialOnce failed: %v", err)
	}
	_ = conn.Close()
	if lookups != 1 {
		t.Fatalf("expected exactly 1 DNS lookup (direct IP dial), got %d", lookups)
	}
}

func TestSSRF_ReservedCIDRsTrailingDotsZonesAndAllowPrivateMetadata(t *testing.T) {
	// 1. Newly added reserved/transition/documentation/metadata CIDRs, trailing dots, and scoped IPv6 zones.
	blockedStrict := []string{
		"http://localhost./admin",
		"http://localhost../admin",
		"http://sub.localhost./x",
		"http://metadata.google.internal./computeMetadata/v1/",
		"http://metadata.google.internal../computeMetadata/v1/",
		"http://[::169.254.169.254]/ipv4-compat-metadata",
		"http://[::10.0.0.1]/ipv4-compat-private",
		"http://[2002:a9fe:a9fe::1]/6to4-metadata",
		"http://[2001:0:4136:e378:8000:63bf:3fff:fdd2]/teredo",
		"http://198.18.0.1/rfc2544-low",
		"http://198.19.255.254/rfc2544-high",
		"http://192.0.0.1/ietf-protocol",
		"http://192.0.2.1/doc-test-net-1",
		"http://198.51.100.1/doc-test-net-2",
		"http://203.0.113.1/doc-test-net-3",
		"http://[2001:db8::1]/doc-v6",
		"http://[fd00:ec2::254]/aws-ipv6-imds",
		"http://[fe80::1%25eth0]/zoned-link-local",
		"http://[::1%25lo0]/zoned-loopback",
	}
	for _, raw := range blockedStrict {
		if err := ValidateExternalURL(raw, false); !errors.Is(err, ErrSSRFBlocked) {
			t.Errorf("ValidateExternalURL(%q, false) = %v, want ErrSSRFBlocked", raw, err)
		}
	}

	// 2. Even with allowPrivate=true, metadata, link-local, NAT64, IPv4-compat metadata, and zoned IPv6 stay blocked.
	alwaysBlocked := []string{
		"http://169.254.169.254/latest/meta-data/",
		"http://[fe80::1]/link-local",
		"http://[fe80::1%25eth0]/zoned-link-local",
		"http://[::1%25lo0]/zoned-loopback",
		"http://[fd00:ec2::254]/latest/meta-data/",
		"http://[64:ff9b::169.254.169.254]/nat64-metadata",
		"http://[64:ff9b:1::169.254.169.254]/nat64-local-metadata",
		"http://[::169.254.169.254]/ipv4-compat-metadata",
		"http://[::ffff:169.254.169.254]/ipv4-mapped-metadata",
		"http://[2002:a9fe:a9fe::1]/6to4-metadata",
		"http://metadata.google.internal/computeMetadata/v1/",
		"http://metadata.google.internal./computeMetadata/v1/",
	}
	for _, raw := range alwaysBlocked {
		if err := ValidateExternalURL(raw, true); !errors.Is(err, ErrSSRFBlocked) {
			t.Errorf("ValidateExternalURL(%q, true) = %v, want ErrSSRFBlocked", raw, err)
		}
	}

	// 3. allowPrivate=true still permits private/loopback addresses including IPv6 loopback [::1] and localhost.
	allowedPrivate := []string{
		"http://127.0.0.1:8080/health",
		"http://[::1]:8080/health",
		"http://localhost./health",
		"http://10.0.0.5:8080/internal",
		"http://100.64.0.10:8080/mesh",
		"http://[fd12:3456::1]:8080/ula",
	}
	for _, raw := range allowedPrivate {
		if err := ValidateExternalURL(raw, true); err != nil {
			t.Errorf("ValidateExternalURL(%q, true) = %v, want nil", raw, err)
		}
	}

	// 4. DialContext rejects zoned IPs, trailing-dot blocked hostnames, and always-blocked IPs even when allowPrivate=true.
	dialAllowPrivate := newSSRFSafeDialContextWithResolver(&net.Dialer{Timeout: time.Second}, true,
		func(_ context.Context, _, host string) ([]netip.Addr, error) {
			switch host {
			case "meta-rebind.example":
				return []netip.Addr{netip.MustParseAddr("169.254.169.254")}, nil
			case "v6imds-rebind.example":
				return []netip.Addr{netip.MustParseAddr("fd00:ec2::254")}, nil
			case "compat-rebind.example":
				return []netip.Addr{netip.MustParseAddr("::169.254.169.254")}, nil
			default:
				return []netip.Addr{netip.MustParseAddr("64:ff9b::169.254.169.254")}, nil
			}
		},
	)
	for _, target := range []string{
		"[fe80::1%eth0]:80",
		"[::1%lo0]:80",
		"169.254.169.254:80",
		"[fd00:ec2::254]:80",
		"[::169.254.169.254]:80",
		"metadata.google.internal.:80",
		"meta-rebind.example:80",
		"v6imds-rebind.example:80",
		"compat-rebind.example:80",
		"nat64-rebind.example:80",
	} {
		conn, err := dialAllowPrivate(context.Background(), "tcp", target)
		if conn != nil {
			_ = conn.Close()
		}
		if !errors.Is(err, ErrSSRFBlocked) {
			t.Errorf("dialAllowPrivate(%q) = %v, want ErrSSRFBlocked", target, err)
		}
	}

	// Trailing-dot localhost blocked when allowPrivate=false.
	dialStrict := NewSSRFSafeDialContext(&net.Dialer{Timeout: time.Second}, false)
	if conn, err := dialStrict(context.Background(), "tcp", "localhost.:80"); !errors.Is(err, ErrSSRFBlocked) {
		if conn != nil {
			_ = conn.Close()
		}
		t.Fatalf("dialStrict(localhost.:80) = %v, want ErrSSRFBlocked", err)
	}
}

func TestNewSSRFSafeCheckRedirect(t *testing.T) {
	checkStrict := NewSSRFSafeCheckRedirect(false)
	checkPrivate := NewSSRFSafeCheckRedirect(true)

	mustReq := func(raw string) *http.Request {
		t.Helper()
		req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, raw, http.NoBody)
		if err != nil {
			t.Fatalf("NewRequest(%q): %v", raw, err)
		}
		return req
	}

	// 1. Valid HTTPS -> HTTPS and HTTP -> HTTPS public redirect hops succeed.
	if err := checkStrict(mustReq("https://cdn.example.com/file"), []*http.Request{mustReq("https://example.com/start")}); err != nil {
		t.Fatalf("expected valid https redirect to pass, got %v", err)
	}
	if err := checkStrict(mustReq("https://example.com/secure"), []*http.Request{mustReq("http://example.com/start")}); err != nil {
		t.Fatalf("expected http->https upgrade to pass, got %v", err)
	}

	// 2. HTTPS -> HTTP downgrade is rejected (both allowPrivate=false and allowPrivate=true).
	if err := checkStrict(mustReq("http://example.com/downgrade"), []*http.Request{mustReq("https://example.com/start")}); !errors.Is(err, ErrSSRFBlocked) {
		t.Fatalf("expected ErrSSRFBlocked on https->http downgrade (strict), got %v", err)
	}
	if err := checkPrivate(mustReq("http://127.0.0.1:8080/downgrade"), []*http.Request{mustReq("https://127.0.0.1:8443/start")}); !errors.Is(err, ErrSSRFBlocked) {
		t.Fatalf("expected ErrSSRFBlocked on https->http downgrade (allowPrivate), got %v", err)
	}

	// 3. Non-http(s) scheme is rejected.
	if err := checkStrict(mustReq("file:///etc/passwd"), []*http.Request{mustReq("https://example.com/start")}); !errors.Is(err, ErrInvalidURL) {
		t.Fatalf("expected ErrInvalidURL on file:// redirect, got %v", err)
	}

	// 4. Redirect to internal/metadata target is blocked.
	if err := checkStrict(mustReq("http://127.0.0.1/admin"), []*http.Request{mustReq("http://example.com/start")}); !errors.Is(err, ErrSSRFBlocked) {
		t.Fatalf("expected ErrSSRFBlocked on loopback redirect, got %v", err)
	}
	if err := checkPrivate(mustReq("http://169.254.169.254/latest/meta-data/"), []*http.Request{mustReq("http://127.0.0.1/start")}); !errors.Is(err, ErrSSRFBlocked) {
		t.Fatalf("expected ErrSSRFBlocked on metadata redirect even with allowPrivate=true, got %v", err)
	}

	// 5. Enforces 10-hop redirect limit.
	via := make([]*http.Request, 9)
	for i := range via {
		via[i] = mustReq("https://example.com/hop")
	}
	if err := checkStrict(mustReq("https://example.com/final"), via); err != nil {
		t.Fatalf("expected 9th redirect hop to pass, got %v", err)
	}
	via = append(via, mustReq("https://example.com/hop10"))
	if err := checkStrict(mustReq("https://example.com/too-many"), via); !errors.Is(err, ErrTooManyRedirects) {
		t.Fatalf("expected ErrTooManyRedirects at 10th redirect, got %v", err)
	}

	// 6. End-to-end http.Client redirect loop stops cleanly with ErrTooManyRedirects.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/loop", http.StatusFound)
	}))
	defer srv.Close()

	cli := srv.Client()
	cli.CheckRedirect = NewSSRFSafeCheckRedirect(true)
	req := mustReq(srv.URL + "/loop")
	resp, err := cli.Do(req)
	if resp != nil {
		_ = resp.Body.Close()
	}
	if !errors.Is(err, ErrTooManyRedirects) {
		t.Fatalf("expected ErrTooManyRedirects from redirect loop, got %v", err)
	}
}
