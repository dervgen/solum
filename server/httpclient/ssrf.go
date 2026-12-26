package httpclient

import (
	"context"
	"net"
	"net/http"
	"net/netip"

	"github.com/dervgen/solum/core/netguard"
)

var (
	// ErrSSRFBlocked indicates a target host or resolved IP address is blocked
	// by SSRF protection rules.
	ErrSSRFBlocked = netguard.ErrBlocked

	// ErrInvalidURL indicates a malformed or disallowed external URL.
	ErrInvalidURL = netguard.ErrInvalidURL

	// ErrTooManyRedirects indicates a redirect chain exceeded the redirect limit.
	ErrTooManyRedirects = netguard.ErrTooManyRedirects
)

type lookupNetIPFunc = netguard.LookupFunc

// ValidateExternalURL validates rawURL syntax, enforces http/https schemes, and
// delegates SSRF host/IP enforcement to github.com/dervgen/solum/core/netguard.
func ValidateExternalURL(rawURL string, allowPrivate bool) error {
	return netguard.ValidateURL(rawURL, netguard.Policy{AllowPrivate: allowPrivate})
}

// NewSSRFSafeCheckRedirect returns an http.Client CheckRedirect callback backed
// by github.com/dervgen/solum/core/netguard.
func NewSSRFSafeCheckRedirect(allowPrivate bool) func(req *http.Request, via []*http.Request) error {
	return netguard.CheckRedirect(netguard.Policy{AllowPrivate: allowPrivate})
}

// NewSSRFSafeDialContext returns a DialContext wrapper backed by
// github.com/dervgen/solum/core/netguard.
func NewSSRFSafeDialContext(base *net.Dialer, allowPrivate bool) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return netguard.SafeDialContext(base, netguard.Policy{AllowPrivate: allowPrivate})
}

func newSSRFSafeDialContextWithResolver(
	base *net.Dialer,
	allowPrivate bool,
	lookup lookupNetIPFunc,
) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return netguard.SafeDialContextWithLookup(base, netguard.Policy{AllowPrivate: allowPrivate}, lookup)
}

var _ = netip.Addr{}
