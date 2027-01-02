// Package netguard provides canonical zero-dependency SSRF IP/hostname/URL
// validation, DNS-rebinding-resistant outbound dialers, redirect guards, and
// URL credential redaction built on net/netip.
package netguard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

const (
	schemeHTTP              = "http"
	schemeHTTPS             = "https"
	defaultSafeHTTPTimeout  = 10 * time.Second
	defaultMaxSSRFRedirects = 10
)

var (
	// ErrBlocked indicates a target host, URL, or resolved IP is disallowed by SSRF policy.
	ErrBlocked = errors.New("netguard: ssrf blocked target address")
	// ErrInvalidURL indicates a malformed or disallowed external URL.
	ErrInvalidURL = errors.New("netguard: invalid external url")
	// ErrTooManyRedirects indicates a redirect chain exceeded MaxRedirects hops.
	ErrTooManyRedirects = errors.New("netguard: redirect limit exceeded")
)

var ipv4CompatPrefix = netip.MustParsePrefix("::/96")

// alwaysBlockedCIDRs are blocked unconditionally even when Policy.AllowPrivate is true
// (cloud metadata endpoints including Alibaba 100.100.100.200 & AWS IMDSv2, link-local,
// NAT64, IPv4-translated SIIT, 6to4, and Teredo transition ranges).
var alwaysBlockedCIDRs = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),          // RFC 1122 "this network" / unspecified block
	netip.MustParsePrefix("169.254.0.0/16"),     // RFC 3927 IPv4 link-local & cloud metadata
	netip.MustParsePrefix("100.100.100.200/32"), // Alibaba Cloud instance metadata
	netip.MustParsePrefix("64:ff9b::/96"),       // RFC 6052 NAT64 well-known prefix
	netip.MustParsePrefix("64:ff9b:1::/48"),     // RFC 8215 NAT64 local-use prefix
	netip.MustParsePrefix("2001::/32"),          // RFC 4380 Teredo tunneling
	netip.MustParsePrefix("2002::/16"),          // RFC 3056 6to4 tunneling
	netip.MustParsePrefix("::ffff:0:0:0/96"),    // RFC 2765 IPv4-translated (SIIT)
	netip.MustParsePrefix("fd00:ec2::/32"),      // AWS EC2 IPv6 instance metadata (IMDSv2)
}

var blockedCIDRs = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),          // RFC 1122 "this network"
	netip.MustParsePrefix("100.64.0.0/10"),      // RFC 6598 CGNAT / overlay mesh
	netip.MustParsePrefix("100.100.100.200/32"), // Alibaba Cloud instance metadata
	netip.MustParsePrefix("169.254.0.0/16"),     // RFC 3927 IPv4 link-local & cloud metadata
	netip.MustParsePrefix("192.0.0.0/24"),       // RFC 6890 IETF protocol assignments
	netip.MustParsePrefix("192.0.2.0/24"),       // RFC 5737 TEST-NET-1 documentation
	netip.MustParsePrefix("198.18.0.0/15"),      // RFC 2544 benchmark testing
	netip.MustParsePrefix("198.51.100.0/24"),    // RFC 5737 TEST-NET-2 documentation
	netip.MustParsePrefix("203.0.113.0/24"),     // RFC 5737 TEST-NET-3 documentation
	netip.MustParsePrefix("240.0.0.0/4"),        // RFC 1112 reserved & broadcast
	netip.MustParsePrefix("255.255.255.255/32"), // limited broadcast
	netip.MustParsePrefix("::/96"),              // RFC 4291 deprecated IPv4-compatible IPv6
	netip.MustParsePrefix("64:ff9b::/96"),       // RFC 6052 NAT64 well-known prefix
	netip.MustParsePrefix("64:ff9b:1::/48"),     // RFC 8215 NAT64 local-use prefix
	netip.MustParsePrefix("100::/64"),           // RFC 6666 discard-only prefix
	netip.MustParsePrefix("2001::/32"),          // RFC 4380 Teredo tunneling
	netip.MustParsePrefix("2001:db8::/32"),      // RFC 3849 IPv6 documentation
	netip.MustParsePrefix("2002::/16"),          // RFC 3056 6to4 tunneling
	netip.MustParsePrefix("::ffff:0:0:0/96"),    // RFC 2765 IPv4-translated (SIIT)
	netip.MustParsePrefix("fd00:ec2::/32"),      // AWS EC2 IPv6 instance metadata (IMDSv2)
	netip.MustParsePrefix("fec0::/10"),          // RFC 3879 deprecated site-local
}

var rfc1918CIDRs = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
}

// Policy customizes SSRF filtering rules for outbound HTTP requests and dialers.
type Policy struct {
	AllowCIDRs                      []netip.Prefix
	AllowEndpoints                  []string
	PinnedLoopbackHostPorts         []string
	MaxRedirects                    int
	AllowPrivate                    bool
	AllowLoopback                   bool
	AllowRFC1918                    bool
	BlockExternalToInternalRedirect bool
	StripAuthOnCrossHostRedirect    bool
}

// LookupFunc abstracts DNS resolution for deterministic testing.
type LookupFunc func(ctx context.Context, network, host string) ([]netip.Addr, error)

func unwrapAddr(addr netip.Addr) netip.Addr {
	addr = addr.Unmap()
	if addr.Is6() && ipv4CompatPrefix.Contains(addr) {
		b := addr.As16()
		v4 := netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})
		if !v4.IsUnspecified() && v4 != netip.AddrFrom4([4]byte{0, 0, 0, 1}) {
			return v4
		}
	}
	return addr
}

// IsMetadataOrSpecialAddr reports whether addr is a cloud metadata, link-local,
// multicast, unspecified, or IPv6 transition/tunnel address that must always be blocked.
func IsMetadataOrSpecialAddr(addr netip.Addr) bool {
	if !addr.IsValid() || addr.Zone() != "" {
		return true
	}
	unmapped := addr.Unmap()
	if unmapped.IsUnspecified() ||
		unmapped.IsLinkLocalUnicast() ||
		unmapped.IsLinkLocalMulticast() ||
		unmapped.IsMulticast() ||
		unmapped.IsInterfaceLocalMulticast() {
		return true
	}
	for _, p := range alwaysBlockedCIDRs {
		if p.Contains(addr) || p.Contains(unmapped) {
			return true
		}
	}
	if unwrapped := unwrapAddr(addr); unwrapped != unmapped {
		if unwrapped.IsLinkLocalUnicast() || unwrapped.IsLinkLocalMulticast() || unwrapped.IsMulticast() {
			return true
		}
		for _, p := range alwaysBlockedCIDRs {
			if p.Contains(unwrapped) {
				return true
			}
		}
	}
	return false
}

// IsDisallowedAddr reports whether addr is disallowed under policy.
func IsDisallowedAddr(addr netip.Addr, policy Policy) bool {
	if IsMetadataOrSpecialAddr(addr) {
		return true
	}
	unmapped := addr.Unmap()
	unwrapped := unwrapAddr(addr)
	if policy.AllowPrivate {
		return false
	}
	// Reject all IPv4-mapped IPv6 literals (::ffff:a.b.c.d) under strict policy
	// to prevent parser/stack confusion bypasses.
	if addr.Is4In6() {
		return true
	}
	if policy.AllowLoopback && (unmapped.IsLoopback() || unwrapped.IsLoopback()) {
		return false
	}
	if policy.AllowRFC1918 && (isRFC1918Addr(unmapped) || isRFC1918Addr(unwrapped)) {
		return false
	}
	for _, allowed := range policy.AllowCIDRs {
		if allowed.Contains(unmapped) || allowed.Contains(unwrapped) {
			return false
		}
	}
	if unmapped.IsLoopback() || unmapped.IsPrivate() || unwrapped.IsLoopback() || unwrapped.IsPrivate() {
		return true
	}
	for _, p := range blockedCIDRs {
		if p.Contains(addr) || p.Contains(unmapped) || p.Contains(unwrapped) {
			return true
		}
	}
	return false
}

// IsDisallowedIP reports whether a net.IP is blocked by default strict SSRF rules.
func IsDisallowedIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return true
	}
	return IsDisallowedAddr(addr, Policy{})
}

// IsNumericOrHexHost reports whether every dot-separated label is decimal digits or 0x hex,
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

func normalizeHostname(host string) string {
	return strings.TrimRight(strings.ToLower(strings.TrimSpace(host)), ".")
}

func isRFC1918Addr(addr netip.Addr) bool {
	for _, p := range rfc1918CIDRs {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func isAlwaysBlockedHostname(host string) bool {
	h := normalizeHostname(host)
	return h == "metadata.google.internal" ||
		strings.HasSuffix(h, ".metadata.google.internal") ||
		h == "metadata" ||
		h == "metadata.goog" ||
		strings.HasSuffix(h, ".metadata.goog") ||
		h == "instance-data"
}

func isLoopbackHostname(host string) bool {
	h := normalizeHostname(host)
	return h == "localhost" || strings.HasSuffix(h, ".localhost")
}

// ResolvePinnedLoopbackHostPort returns the canonical `ip:port` literal (e.g.
// `127.0.0.1:9000` or `[::1]:9000`) only when rawURL uses an explicit loopback
// IP literal. Hostnames such as `localhost` are rejected to prevent DNS rebinding.
func ResolvePinnedLoopbackHostPort(rawURL string) (string, bool) {
	u, err := url.Parse(strings.TrimRight(strings.TrimSpace(rawURL), "/"))
	if err != nil || u.Host == "" {
		return "", false
	}
	addr, err := netip.ParseAddr(u.Hostname())
	if err != nil || !addr.IsValid() || !addr.Unmap().IsLoopback() {
		return "", false
	}
	port := u.Port()
	if port == "" {
		switch strings.ToLower(u.Scheme) {
		case schemeHTTPS:
			port = "443"
		case schemeHTTP:
			port = "80"
		default:
			return "", false
		}
	}
	return net.JoinHostPort(addr.Unmap().String(), port), true
}

func matchesAllowedHostPort(host, port string, endpoints []string) bool {
	if len(endpoints) == 0 {
		return false
	}
	normHost := normalizeHostname(host)
	for _, ep := range endpoints {
		eu, err := url.Parse(strings.TrimSpace(ep))
		if err != nil || eu.Host == "" {
			continue
		}
		epHost := normalizeHostname(eu.Hostname())
		epPort := eu.Port()
		if epPort == "" {
			if strings.EqualFold(eu.Scheme, schemeHTTPS) {
				epPort = "443"
			} else {
				epPort = "80"
			}
		}
		if epHost == normHost && epPort == port {
			return true
		}
	}
	return false
}

func matchesPinnedLoopback(host, port string, pinned []string) (string, bool) {
	if len(pinned) == 0 {
		return "", false
	}
	addr, err := netip.ParseAddr(strings.Trim(strings.TrimSpace(host), "[]"))
	if err != nil || !addr.IsValid() || !addr.Unmap().IsLoopback() {
		return "", false
	}
	canonical := net.JoinHostPort(addr.Unmap().String(), port)
	for _, candidate := range pinned {
		if strings.TrimSpace(candidate) == canonical {
			return canonical, true
		}
	}
	return "", false
}

func isLocalOrInternalHostname(host string) bool {
	h := normalizeHostname(host)
	return h == "localhost" ||
		strings.HasSuffix(h, ".localhost") ||
		strings.HasSuffix(h, ".local") ||
		strings.HasSuffix(h, ".internal")
}

type externalRedirectOriginKey struct{}

func withExternalRedirectOrigin(ctx context.Context) context.Context {
	return context.WithValue(ctx, externalRedirectOriginKey{}, true)
}

func hasExternalRedirectOrigin(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	v, ok := ctx.Value(externalRedirectOriginKey{}).(bool)
	return ok && v
}

func canonicalHostPort(u *url.URL) (string, string) {
	host := normalizeHostname(u.Hostname())
	port := u.Port()
	if port == "" {
		if strings.EqualFold(u.Scheme, schemeHTTPS) {
			port = "443"
		} else {
			port = "80"
		}
	}
	return host, port
}

func matchesAllowedEndpoint(rawURL string, endpoints []string) bool {
	if len(endpoints) == 0 {
		return false
	}
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Host == "" {
		return false
	}
	targetHost, targetPort := canonicalHostPort(u)
	targetScheme := strings.ToLower(u.Scheme)
	for _, ep := range endpoints {
		eu, err := url.Parse(strings.TrimSpace(ep))
		if err != nil || eu.Host == "" {
			continue
		}
		epHost, epPort := canonicalHostPort(eu)
		if strings.EqualFold(eu.Scheme, targetScheme) && epHost == targetHost && epPort == targetPort {
			return true
		}
	}
	return false
}

// ValidateSafeHost enforces strict SSRF host safety on a hostname or literal IP.
func ValidateSafeHost(host string) error {
	return ValidateHostWithPolicy(host, Policy{})
}

// ValidateHostWithPolicy enforces SSRF host safety under policy.
func ValidateHostWithPolicy(host string, policy Policy) error {
	h := strings.TrimSpace(host)
	if h == "" {
		return fmt.Errorf("%w: host must not be empty", ErrInvalidURL)
	}
	if strings.Contains(h, "%") {
		return fmt.Errorf("%w: scoped IPv6 zone identifier %q is forbidden", ErrBlocked, host)
	}
	if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
		inner := h[1 : len(h)-1]
		if inner == "" || strings.ContainsAny(inner, "[]") {
			return fmt.Errorf("%w: invalid bracketed host %q", ErrInvalidURL, host)
		}
		addr, err := netip.ParseAddr(inner)
		if err != nil || !addr.Is6() {
			return fmt.Errorf("%w: invalid bracketed IPv6 host %q", ErrInvalidURL, host)
		}
		if IsDisallowedAddr(addr, policy) {
			return fmt.Errorf("%w: restricted IP %s", ErrBlocked, addr.String())
		}
		return nil
	}
	if strings.ContainsAny(h, "[]") {
		return fmt.Errorf("%w: invalid host %q", ErrInvalidURL, host)
	}
	lowerHost := normalizeHostname(h)
	if lowerHost == "" {
		return fmt.Errorf("%w: invalid host %q", ErrInvalidURL, host)
	}
	if isAlwaysBlockedHostname(lowerHost) {
		return fmt.Errorf("%w: metadata host %q is forbidden", ErrBlocked, host)
	}
	if !policy.AllowPrivate && isLocalOrInternalHostname(lowerHost) {
		if !policy.AllowLoopback || !isLoopbackHostname(lowerHost) {
			return fmt.Errorf("%w: local or internal host %q is forbidden", ErrBlocked, host)
		}
	}
	if strings.Contains(lowerHost, "..") {
		return fmt.Errorf("%w: invalid host %q", ErrInvalidURL, host)
	}
	if addr, err := netip.ParseAddr(lowerHost); err == nil {
		if IsDisallowedAddr(addr, policy) {
			return fmt.Errorf("%w: restricted IP %s", ErrBlocked, addr.String())
		}
		return nil
	}
	if IsNumericOrHexHost(lowerHost) {
		return fmt.Errorf("%w: non-canonical numeric IP host %q is forbidden", ErrBlocked, host)
	}
	return nil
}

// ValidateURL validates rawURL syntax, enforces http/https schemes, and checks
// host/IP safety under policy.
func ValidateURL(rawURL string, policy Policy) error {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return fmt.Errorf("%w: empty url", ErrInvalidURL)
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidURL, err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != schemeHTTP && scheme != schemeHTTPS {
		return fmt.Errorf("%w: unsupported scheme %q", ErrInvalidURL, u.Scheme)
	}
	host := u.Hostname()
	if host == "" {
		return fmt.Errorf("%w: missing host", ErrInvalidURL)
	}
	if matchesAllowedEndpoint(trimmed, policy.AllowEndpoints) {
		// Still block metadata hosts/IPs even for explicitly allowed endpoints.
		if isAlwaysBlockedHostname(host) {
			return fmt.Errorf("%w: metadata host %q is forbidden", ErrBlocked, host)
		}
		if addr, err := netip.ParseAddr(host); err == nil && IsMetadataOrSpecialAddr(addr) {
			return fmt.Errorf("%w: metadata IP %s is forbidden", ErrBlocked, addr.String())
		}
		return nil
	}
	if len(policy.PinnedLoopbackHostPorts) > 0 {
		port := u.Port()
		if port == "" {
			if scheme == schemeHTTPS {
				port = "443"
			} else {
				port = "80"
			}
		}
		if _, ok := matchesPinnedLoopback(host, port, policy.PinnedLoopbackHostPorts); ok {
			return nil
		}
	}
	return ValidateHostWithPolicy(host, policy)
}

// SafeDialContext returns a net.Dialer DialContext wrapper that validates literal IPs
// and DNS-resolved addresses against policy before connecting, preventing DNS-rebinding SSRF.
func SafeDialContext(base *net.Dialer, policy Policy) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return SafeDialContextWithLookup(base, policy, nil)
}

// SafeDialContextWithLookup is SafeDialContext with an injectable DNS lookup function.
func SafeDialContextWithLookup(base *net.Dialer, policy Policy, lookup LookupFunc) func(ctx context.Context, network, addr string) (net.Conn, error) {
	if base == nil {
		base = &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
	}
	if lookup == nil {
		lookup = net.DefaultResolver.LookupNetIP
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		effectivePolicy := policy
		if policy.BlockExternalToInternalRedirect && hasExternalRedirectOrigin(ctx) {
			// Enforce strict public-only policy on subsequent hops after an external origin
			// so DNS rebinding or external->internal alias records cannot pivot to private IPs.
			effectivePolicy = Policy{
				MaxRedirects:                    policy.MaxRedirects,
				BlockExternalToInternalRedirect: true,
				StripAuthOnCrossHostRedirect:    policy.StripAuthOnCrossHostRedirect,
			}
		}
		host, port, splitErr := net.SplitHostPort(addr)
		if splitErr != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalidURL, splitErr)
		}
		if pinnedAddr, ok := matchesPinnedLoopback(host, port, effectivePolicy.PinnedLoopbackHostPorts); ok {
			return base.DialContext(ctx, network, pinnedAddr)
		}
		allowedEndpoint := matchesAllowedHostPort(host, port, effectivePolicy.AllowEndpoints)
		if allowedEndpoint {
			if isAlwaysBlockedHostname(host) {
				return nil, fmt.Errorf("%w: metadata host %q is forbidden", ErrBlocked, host)
			}
		} else if err := ValidateHostWithPolicy(host, effectivePolicy); err != nil {
			return nil, err
		}
		if parsed, parseErr := netip.ParseAddr(host); parseErr == nil {
			if allowedEndpoint {
				if IsMetadataOrSpecialAddr(parsed) {
					return nil, fmt.Errorf("%w: metadata IP %s", ErrBlocked, parsed.String())
				}
			} else if IsDisallowedAddr(parsed, effectivePolicy) {
				return nil, fmt.Errorf("%w: restricted IP %s", ErrBlocked, parsed.String())
			}
			return base.DialContext(ctx, network, net.JoinHostPort(parsed.Unmap().String(), port))
		}
		ips, lookupErr := lookup(ctx, "ip", host)
		if lookupErr != nil {
			return nil, lookupErr
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("%w: no IP addresses resolved for %q", ErrBlocked, host)
		}
		for _, ip := range ips {
			if allowedEndpoint {
				if IsMetadataOrSpecialAddr(ip) {
					return nil, fmt.Errorf("%w: resolved metadata IP %s for %q", ErrBlocked, ip.String(), host)
				}
			} else if IsDisallowedAddr(ip, effectivePolicy) {
				return nil, fmt.Errorf("%w: resolved restricted IP %s for %q", ErrBlocked, ip.String(), host)
			}
		}
		var lastErr error
		for _, ip := range ips {
			conn, dialErr := base.DialContext(ctx, network, net.JoinHostPort(ip.Unmap().String(), port))
			if dialErr == nil {
				return conn, nil
			}
			lastErr = dialErr
		}
		return nil, lastErr
	}
}

// CheckRedirect returns an http.Client CheckRedirect callback that caps redirects,
// blocks HTTPS->HTTP downgrades, validates every redirect target against policy, and
// optionally blocks external->internal redirect pivots.
func CheckRedirect(policy Policy) func(req *http.Request, via []*http.Request) error {
	maxHops := policy.MaxRedirects
	if maxHops <= 0 {
		maxHops = defaultMaxSSRFRedirects
	}
	return func(req *http.Request, via []*http.Request) error {
		if len(via) >= maxHops {
			return ErrTooManyRedirects
		}
		if req == nil || req.URL == nil {
			return fmt.Errorf("%w: missing redirect target", ErrInvalidURL)
		}
		if err := ValidateURL(req.URL.String(), policy); err != nil {
			return err
		}
		if strings.EqualFold(req.URL.Scheme, schemeHTTP) {
			for _, prev := range via {
				if prev != nil && prev.URL != nil && strings.EqualFold(prev.URL.Scheme, schemeHTTPS) {
					return fmt.Errorf("%w: https to http redirect downgrade is forbidden", ErrBlocked)
				}
			}
		}
		if len(via) > 0 {
			if policy.StripAuthOnCrossHostRedirect {
				crossHost := false
				for _, hop := range via {
					if hop != nil && hop.URL != nil && !strings.EqualFold(hop.URL.Host, req.URL.Host) {
						crossHost = true
						break
					}
				}
				if crossHost {
					req.Header.Del("Authorization")
					req.Header.Del("Proxy-Authorization")
					req.Header.Del("Cookie")
					req.Header.Del("X-Api-Key")
				}
			}
			if policy.BlockExternalToInternalRedirect {
				anyExternal := false
				for _, hop := range via {
					if hop != nil && hop.URL != nil && ValidateURL(hop.URL.String(), Policy{}) == nil {
						anyExternal = true
						break
					}
				}
				if anyExternal {
					if ValidateURL(req.URL.String(), Policy{}) != nil {
						return fmt.Errorf("%w: external-to-internal redirect pivot to %q is forbidden", ErrBlocked, RedactURL(req.URL.String()))
					}
					*req = *req.WithContext(withExternalRedirectOrigin(req.Context()))
				}
			}
		}
		return nil
	}
}

type externalRedirectRoundTripper struct {
	primary *http.Transport
	strict  *http.Transport
}

func (rt *externalRedirectRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if req != nil && hasExternalRedirectOrigin(req.Context()) && rt.strict != nil {
		return rt.strict.RoundTrip(req)
	}
	return rt.primary.RoundTrip(req)
}

// CloseIdleConnections closes idle connections on both the primary and strict transports.
func (rt *externalRedirectRoundTripper) CloseIdleConnections() {
	if rt.primary != nil {
		rt.primary.CloseIdleConnections()
	}
	if rt.strict != nil {
		rt.strict.CloseIdleConnections()
	}
}

// WrapTransport isolates keep-alive connection pools for external->internal redirect hops
// when policy.BlockExternalToInternalRedirect is enabled alongside relaxed private/loopback rules,
// preventing an external redirect from reusing a pre-warmed internal keep-alive connection.
func WrapTransport(base *http.Transport, policy Policy) http.RoundTripper {
	return wrapTransportWithLookup(base, policy, nil)
}

func wrapTransportWithLookup(base *http.Transport, policy Policy, lookup LookupFunc) http.RoundTripper {
	if base == nil || !policy.BlockExternalToInternalRedirect {
		return base
	}
	if !policy.AllowPrivate && !policy.AllowLoopback &&
		len(policy.AllowCIDRs) == 0 && len(policy.AllowEndpoints) == 0 &&
		len(policy.PinnedLoopbackHostPorts) == 0 {
		return base
	}
	strict := base.Clone()
	strict.Proxy = nil
	strict.DialContext = SafeDialContextWithLookup(nil, Policy{
		MaxRedirects:                    policy.MaxRedirects,
		BlockExternalToInternalRedirect: true,
		StripAuthOnCrossHostRedirect:    policy.StripAuthOnCrossHostRedirect,
	}, lookup)
	return &externalRedirectRoundTripper{
		primary: base,
		strict:  strict,
	}
}

// NewSafeHTTPClient builds an HTTP client with SSRF-safe dial filtering, Proxy disabled,
// and automatic redirects disabled by default (or validated if Policy.MaxRedirects > 0).
func NewSafeHTTPClient(timeout time.Duration, policies ...Policy) *http.Client {
	if timeout <= 0 {
		timeout = defaultSafeHTTPTimeout
	}
	var policy Policy
	if len(policies) > 0 {
		policy = policies[0]
	}
	tr := &http.Transport{
		Proxy:                 nil,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          32,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		DialContext:           SafeDialContext(nil, policy),
	}
	checkRedirect := func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	if policy.MaxRedirects > 0 {
		checkRedirect = CheckRedirect(policy)
	}
	return &http.Client{
		Timeout:       timeout,
		Transport:     WrapTransport(tr, policy),
		CheckRedirect: checkRedirect,
	}
}

// RedactURL strips embedded credentials, query parameters, and fragments from raw
// so presigned URLs or tokens are never leaked in logs or error messages.
func RedactURL(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		sanitized := trimmed
		hasQuery := false
		if idx := strings.IndexAny(sanitized, "?#"); idx >= 0 {
			hasQuery = sanitized[idx] == '?'
			sanitized = sanitized[:idx]
		}
		if schemeIdx := strings.Index(sanitized, "://"); schemeIdx >= 0 {
			rest := sanitized[schemeIdx+3:]
			slashIdx := strings.IndexByte(rest, '/')
			authority := rest
			tail := ""
			if slashIdx >= 0 {
				authority = rest[:slashIdx]
				tail = rest[slashIdx:]
			}
			if atIdx := strings.LastIndexByte(authority, '@'); atIdx >= 0 {
				sanitized = sanitized[:schemeIdx+3] + authority[atIdx+1:] + tail
			}
		} else if atIdx := strings.LastIndexByte(sanitized, '@'); atIdx >= 0 {
			slashIdx := strings.IndexByte(sanitized, '/')
			if slashIdx < 0 || atIdx < slashIdx {
				sanitized = sanitized[atIdx+1:]
			}
		}
		if hasQuery {
			sanitized += "?<redacted>"
		}
		return sanitized
	}
	u.User = nil
	hasQuery := u.RawQuery != ""
	u.RawQuery = ""
	u.ForceQuery = false
	u.Fragment = ""
	out := u.String()
	if hasQuery {
		out += "?<redacted>"
	}
	return out
}
