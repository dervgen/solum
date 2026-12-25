package envelope

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"
)

const defaultSafeHTTPTimeout = 10 * time.Second

var extraBlockedDialCIDRs = mustParseCIDRs([]string{
	"100.64.0.0/10",      // CGNAT / Tailscale / Headscale mesh
	"192.0.0.0/24",       // IETF protocol assignments
	"198.18.0.0/15",      // benchmarking
	"240.0.0.0/4",        // reserved
	"255.255.255.255/32", // limited broadcast
	"64:ff9b::/96",       // NAT64 well-known prefix
	"64:ff9b:1::/48",     // NAT64 local-use prefix
	"::/96",              // deprecated IPv4-compatible IPv6
	"fec0::/10",          // deprecated IPv6 site-local
	"2002::/16",          // 6to4 transition prefix
	"2001::/32",          // Teredo tunneling prefix
})

func mustParseCIDRs(raws []string) []*net.IPNet {
	out := make([]*net.IPNet, 0, len(raws))
	for _, raw := range raws {
		_, n, err := net.ParseCIDR(raw)
		if err != nil {
			panic("invalid CIDR " + raw + ": " + err.Error())
		}
		out = append(out, n)
	}
	return out
}

// IsDisallowedDialIP reports whether ip must be blocked by SSRF-hardened outbound dialers.
func IsDisallowedDialIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip.IsLoopback() || ip.IsPrivate() || IsMetadataOrSpecialIP(ip) {
		return true
	}
	for _, n := range extraBlockedDialCIDRs {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// IsNumericOrHexHost reports whether every dot-separated label is pure decimal digits or 0x hex,
// catching non-canonical IPv4 literals (e.g. 2130706433, 0x7f000001, 127.1, 0177.0.0.1).
func IsNumericOrHexHost(host string) bool {
	labels := strings.Split(host, ".")
	if len(labels) == 0 || len(labels) > 4 {
		return false
	}
	for _, lbl := range labels {
		if lbl == "" {
			return false
		}
		if strings.HasPrefix(lbl, "0x") || strings.HasPrefix(lbl, "0X") {
			if len(lbl) <= 2 {
				return false
			}
			for _, r := range lbl[2:] {
				if (r < '0' || r > '9') && (r < 'a' || r > 'f') && (r < 'A' || r > 'F') {
					return false
				}
			}
			continue
		}
		for _, r := range lbl {
			if r < '0' || r > '9' {
				return false
			}
		}
	}
	return true
}

// ValidateSafeHost enforces SSRF host safety on a parsed hostname or literal IP:
// rejects empty hosts, scoped IPv6 zone identifiers, localhost/.localhost/.local/.internal,
// non-canonical numeric/hex IPv4 literals, and any literal IP blocked by IsDisallowedDialIP.
func ValidateSafeHost(host string) error {
	h := strings.TrimSpace(host)
	if h == "" {
		return fmt.Errorf("host must not be empty")
	}
	if strings.Contains(h, "%") {
		return fmt.Errorf("scoped IPv6 zone identifier %q is forbidden", host)
	}
	if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
		inner := h[1 : len(h)-1]
		if inner == "" || strings.ContainsAny(inner, "[]") {
			return fmt.Errorf("invalid bracketed host %q", host)
		}
		addr, err := netip.ParseAddr(inner)
		if err != nil || !addr.Is6() {
			return fmt.Errorf("invalid bracketed IPv6 host %q", host)
		}
		if addr.Zone() != "" {
			return fmt.Errorf("scoped IPv6 zone identifier %q is forbidden", host)
		}
		ip := net.IP(addr.AsSlice())
		if IsDisallowedDialIP(ip) {
			return fmt.Errorf("refusing restricted IP address %s", ip.String())
		}
		return nil
	}
	if strings.ContainsAny(h, "[]") {
		return fmt.Errorf("invalid host %q", host)
	}
	lowerHost := strings.ToLower(strings.TrimSuffix(h, "."))
	if lowerHost == "" || strings.HasSuffix(lowerHost, ".") || strings.Contains(lowerHost, "..") {
		return fmt.Errorf("invalid host %q", host)
	}
	if lowerHost == "localhost" ||
		strings.HasSuffix(lowerHost, ".localhost") ||
		strings.HasSuffix(lowerHost, ".local") ||
		strings.HasSuffix(lowerHost, ".internal") {
		return fmt.Errorf("refusing local or internal host %q", host)
	}
	if addr, err := netip.ParseAddr(lowerHost); err == nil {
		if addr.Zone() != "" {
			return fmt.Errorf("scoped IPv6 zone identifier %q is forbidden", host)
		}
		ip := net.IP(addr.AsSlice())
		if IsDisallowedDialIP(ip) {
			return fmt.Errorf("refusing restricted IP address %s", ip.String())
		}
		return nil
	}
	if ip := net.ParseIP(lowerHost); ip != nil {
		if IsDisallowedDialIP(ip) {
			return fmt.Errorf("refusing restricted IP address %s", ip.String())
		}
		return nil
	}
	if IsNumericOrHexHost(lowerHost) {
		return fmt.Errorf("non-canonical numeric IP host %q is forbidden", host)
	}
	return nil
}

// SafeDialContext returns a net.Dialer DialContext wrapper that validates literal IPs and
// resolved addresses against IsDisallowedDialIP before opening a connection, preventing
// DNS-rebinding SSRF.
func SafeDialContext(base *net.Dialer) func(ctx context.Context, network, addr string) (net.Conn, error) {
	if base == nil {
		base = &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, splitErr := net.SplitHostPort(addr)
		if splitErr != nil {
			return nil, splitErr
		}
		if strings.Contains(host, "%") {
			return nil, fmt.Errorf("refusing connection to scoped IPv6 zone host %q", host)
		}
		if ip := net.ParseIP(host); ip != nil {
			if IsDisallowedDialIP(ip) {
				return nil, fmt.Errorf("refusing connection to restricted IP %s", ip.String())
			}
			return base.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		}
		ips, lookupErr := net.DefaultResolver.LookupIPAddr(ctx, host)
		if lookupErr != nil {
			return nil, lookupErr
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("no IP addresses resolved for %q", host)
		}
		for _, ipAddr := range ips {
			if IsDisallowedDialIP(ipAddr.IP) {
				return nil, fmt.Errorf("refusing connection to restricted IP %s", ipAddr.IP.String())
			}
		}
		var lastErr error
		for _, ipAddr := range ips {
			conn, dialErr := base.DialContext(ctx, network, net.JoinHostPort(ipAddr.IP.String(), port))
			if dialErr == nil {
				return conn, nil
			}
			lastErr = dialErr
		}
		return nil, lastErr
	}
}

// NewSafeHTTPClient builds an HTTP client with DNS-rebinding-resistant SSRF dial filtering,
// Proxy disabled (so env proxies cannot bypass IP filtering), and automatic redirects disabled.
func NewSafeHTTPClient(timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = defaultSafeHTTPTimeout
	}
	tr := &http.Transport{
		Proxy:                 nil,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          32,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		DialContext:           SafeDialContext(nil),
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}
