package httpclient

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
	schemeHTTP       = "http"
	schemeHTTPS      = "https"
	maxSSRFRedirects = 10
)

var (
	// ErrSSRFBlocked indicates a target host or resolved IP address is blocked
	// by SSRF protection rules.
	ErrSSRFBlocked = errors.New("httpclient: ssrf blocked target address")

	// ErrInvalidURL indicates a malformed or disallowed external URL.
	ErrInvalidURL = errors.New("httpclient: invalid external url")

	// ErrTooManyRedirects indicates a redirect chain exceeded maxSSRFRedirects hops.
	ErrTooManyRedirects = errors.New("httpclient: stopped after 10 redirects")
)

var ipv4CompatPrefix = netip.MustParsePrefix("::/96")

// alwaysBlockedCIDRs are blocked even when allowPrivate is true (cloud metadata,
// link-local, NAT64, IPv4-translated, 6to4, and Teredo transition ranges).
var alwaysBlockedCIDRs = []netip.Prefix{
	netip.MustParsePrefix("169.254.0.0/16"),  // RFC 3927 IPv4 link-local & cloud metadata
	netip.MustParsePrefix("64:ff9b::/96"),    // RFC 6052 NAT64 well-known prefix
	netip.MustParsePrefix("64:ff9b:1::/48"),  // RFC 8215 NAT64 local-use prefix
	netip.MustParsePrefix("2001::/32"),       // RFC 4380 Teredo tunneling
	netip.MustParsePrefix("2002::/16"),       // RFC 3056 6to4 tunneling
	netip.MustParsePrefix("::ffff:0:0:0/96"), // RFC 2765 IPv4-translated (SIIT)
	netip.MustParsePrefix("fd00:ec2::/32"),   // AWS EC2 IPv6 instance metadata (IMDSv2)
}

var blockedCIDRs = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),       // RFC 1122 "this network"
	netip.MustParsePrefix("100.64.0.0/10"),   // RFC 6598 CGNAT / Headscale Mesh VPN
	netip.MustParsePrefix("169.254.0.0/16"),  // RFC 3927 IPv4 link-local & cloud metadata
	netip.MustParsePrefix("192.0.0.0/24"),    // RFC 6890 IETF protocol assignments
	netip.MustParsePrefix("192.0.2.0/24"),    // RFC 5737 TEST-NET-1 documentation
	netip.MustParsePrefix("198.18.0.0/15"),   // RFC 2544 benchmark testing
	netip.MustParsePrefix("198.51.100.0/24"), // RFC 5737 TEST-NET-2 documentation
	netip.MustParsePrefix("203.0.113.0/24"),  // RFC 5737 TEST-NET-3 documentation
	netip.MustParsePrefix("240.0.0.0/4"),     // RFC 1112 reserved & broadcast
	netip.MustParsePrefix("::/96"),           // RFC 4291 deprecated IPv4-compatible IPv6
	netip.MustParsePrefix("64:ff9b::/96"),    // RFC 6052 NAT64 well-known prefix
	netip.MustParsePrefix("64:ff9b:1::/48"),  // RFC 8215 NAT64 local-use prefix
	netip.MustParsePrefix("100::/64"),        // RFC 6666 discard-only prefix
	netip.MustParsePrefix("2001::/32"),       // RFC 4380 Teredo tunneling
	netip.MustParsePrefix("2001:db8::/32"),   // RFC 3849 IPv6 documentation
	netip.MustParsePrefix("2002::/16"),       // RFC 3056 6to4 tunneling
	netip.MustParsePrefix("::ffff:0:0:0/96"), // RFC 2765 IPv4-translated (SIIT)
	netip.MustParsePrefix("fd00:ec2::/32"),   // AWS EC2 IPv6 instance metadata (IMDSv2)
	netip.MustParsePrefix("fec0::/10"),       // RFC 3879 deprecated site-local
}

type lookupNetIPFunc func(ctx context.Context, network, host string) ([]netip.Addr, error)

// ValidateExternalURL validates rawURL syntax, enforces http/https schemes, and
// rejects blocked hostnames or IP literals when allowPrivate is false. Cloud
// metadata, link-local, scoped IPv6 zone IDs, NAT64, and IPv4-compatible metadata
// targets remain blocked even when allowPrivate is true.
// Callers making outbound HTTP requests should pair this with NewSSRFSafeDialContext
// on their http.Transport and NewSSRFSafeCheckRedirect on their http.Client.
func ValidateExternalURL(rawURL string, allowPrivate bool) error {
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
	if host == "" || normalizeHostname(host) == "" {
		return fmt.Errorf("%w: missing host", ErrInvalidURL)
	}
	if strings.Contains(host, "%") {
		return fmt.Errorf("%w: scoped ip zone %q is not allowed", ErrSSRFBlocked, host)
	}
	if isAlwaysBlockedHostname(host) || (!allowPrivate && isBlockedHostname(host)) {
		return fmt.Errorf("%w: hostname %q is not allowed", ErrSSRFBlocked, host)
	}
	if ip, parseErr := netip.ParseAddr(host); parseErr == nil {
		if isAlwaysBlockedIP(ip) || (!allowPrivate && isBlockedIP(ip)) {
			return fmt.Errorf("%w: ip %s is not allowed", ErrSSRFBlocked, ip)
		}
	}
	return nil
}

// NewSSRFSafeCheckRedirect returns an http.Client CheckRedirect callback that
// enforces a maximum of 10 redirect hops, validates every redirect target with
// ValidateExternalURL(req.URL.String(), allowPrivate), and blocks HTTPS -> HTTP
// scheme downgrades.
func NewSSRFSafeCheckRedirect(allowPrivate bool) func(req *http.Request, via []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		if len(via) >= maxSSRFRedirects {
			return ErrTooManyRedirects
		}
		if req == nil || req.URL == nil {
			return fmt.Errorf("%w: missing redirect target", ErrInvalidURL)
		}
		if err := ValidateExternalURL(req.URL.String(), allowPrivate); err != nil {
			return err
		}
		if strings.EqualFold(req.URL.Scheme, schemeHTTP) {
			for _, prev := range via {
				if prev != nil && prev.URL != nil && strings.EqualFold(prev.URL.Scheme, schemeHTTPS) {
					return fmt.Errorf("%w: redirect downgrade from https to http is not allowed", ErrSSRFBlocked)
				}
			}
		}
		return nil
	}
}

// NewSSRFSafeDialContext returns a DialContext function that blocks loopback,
// RFC1918, IPv6 ULA, CGNAT (100.64.0.0/10), link-local/cloud metadata
// (169.254.0.0/16, fe80::/10, fd00:ec2::/32), multicast, unspecified,
// IPv4-mapped/compatible IPv6, NAT64, 6to4, Teredo, documentation, and benchmark
// targets when allowPrivate is false. Cloud metadata, link-local, scoped IPv6
// zones, NAT64, and transition ranges remain blocked even when allowPrivate is true.
//
// For domain names, it resolves DNS once via net.DefaultResolver, validates all
// resolved IP addresses, and dials the validated IP literal directly so DNS
// rebinding cannot redirect the connection to an internal address.
func NewSSRFSafeDialContext(base *net.Dialer, allowPrivate bool) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return newSSRFSafeDialContextWithResolver(base, allowPrivate, net.DefaultResolver.LookupNetIP)
}

func newSSRFSafeDialContextWithResolver(
	base *net.Dialer,
	allowPrivate bool,
	lookup lookupNetIPFunc,
) func(ctx context.Context, network, addr string) (net.Conn, error) {
	dialer := base
	if dialer == nil {
		dialer = &net.Dialer{
			Timeout:   30 * time.Second,
			KeepAlive: 30 * time.Second,
		}
	}
	if lookup == nil {
		lookup = net.DefaultResolver.LookupNetIP
	}

	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid address %q: %w", ErrInvalidURL, addr, err)
		}
		if host == "" || normalizeHostname(host) == "" {
			return nil, fmt.Errorf("%w: empty host in %q", ErrInvalidURL, addr)
		}
		if strings.Contains(host, "%") {
			return nil, fmt.Errorf("%w: scoped ip zone %q is not allowed", ErrSSRFBlocked, host)
		}

		// Direct IP literal: validate and dial directly.
		if ip, parseErr := netip.ParseAddr(host); parseErr == nil {
			if isAlwaysBlockedIP(ip) || (!allowPrivate && isBlockedIP(ip)) {
				return nil, fmt.Errorf("%w: ip %s is not allowed", ErrSSRFBlocked, ip)
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		}

		if isAlwaysBlockedHostname(host) || (!allowPrivate && isBlockedHostname(host)) {
			return nil, fmt.Errorf("%w: hostname %q is not allowed", ErrSSRFBlocked, host)
		}

		ips, err := lookup(ctx, ipLookupNetwork(network), host)
		if err != nil {
			return nil, fmt.Errorf("httpclient: resolve host %q: %w", host, err)
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("httpclient: resolve host %q: no addresses returned", host)
		}

		// Fail closed if any resolved address falls in a blocked range.
		for _, ip := range ips {
			if isAlwaysBlockedIP(ip) || (!allowPrivate && isBlockedIP(ip)) {
				return nil, fmt.Errorf("%w: host %q resolved to blocked ip %s", ErrSSRFBlocked, host, ip)
			}
		}

		var lastErr error
		for _, ip := range ips {
			conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			if dialErr == nil {
				return conn, nil
			}
			lastErr = dialErr
		}
		return nil, lastErr
	}
}

func normalizeHostname(host string) string {
	return strings.TrimRight(strings.ToLower(strings.TrimSpace(host)), ".")
}

func isAlwaysBlockedHostname(host string) bool {
	h := normalizeHostname(host)
	return h == "metadata.google.internal" ||
		strings.HasSuffix(h, ".metadata.google.internal")
}

func isBlockedHostname(host string) bool {
	h := normalizeHostname(host)
	return h == "localhost" ||
		strings.HasSuffix(h, ".localhost") ||
		isAlwaysBlockedHostname(h)
}

func isAlwaysBlockedIP(ip netip.Addr) bool {
	if !ip.IsValid() || ip.Zone() != "" {
		return true
	}
	if ip.Is4In6() && isAlwaysBlockedIP(ip.Unmap()) {
		return true
	}
	if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return true
	}
	if ipv4CompatPrefix.Contains(ip) && !ip.IsLoopback() {
		return true
	}
	for _, prefix := range alwaysBlockedCIDRs {
		if prefix.Contains(ip) {
			return true
		}
	}
	return false
}

func isBlockedIP(ip netip.Addr) bool {
	if isAlwaysBlockedIP(ip) {
		return true
	}
	// Reject all IPv4-mapped IPv6 literals (::ffff:a.b.c.d) to prevent
	// parser/stack confusion bypasses.
	if ip.Is4In6() {
		return true
	}

	if ip.IsLoopback() ||
		ip.IsPrivate() ||
		ip.IsInterfaceLocalMulticast() ||
		ip.IsMulticast() ||
		ip.IsUnspecified() {
		return true
	}

	for _, prefix := range blockedCIDRs {
		if prefix.Contains(ip) {
			return true
		}
	}
	return false
}

func ipLookupNetwork(network string) string {
	switch network {
	case "tcp4", "udp4":
		return "ip4"
	case "tcp6", "udp6":
		return "ip6"
	default:
		return "ip"
	}
}
