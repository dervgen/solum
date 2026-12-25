package httpx

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/dervgen/solum/core/envelope"
)

const defaultSafeClientTimeout = 15 * time.Second

// SafeDialContext delegates to envelope.SafeDialContext so all SSRF-hardened dialers
// share one canonical IP/DNS-rebinding enforcement implementation.
func SafeDialContext(base *net.Dialer) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return envelope.SafeDialContext(base)
}

// NewSafeTransport builds an *http.Transport with SSRF-hardened SafeDialContext.
// When proxyURL is nil, inherited environment proxies are disabled so HTTP_PROXY/HTTPS_PROXY
// cannot bypass IP filtering.
func NewSafeTransport(proxyURL *url.URL) *http.Transport {
	tr := &http.Transport{
		Proxy:                 nil,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          32,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		DialContext:           SafeDialContext(nil),
	}
	if proxyURL != nil {
		tr.Proxy = http.ProxyURL(proxyURL)
	}
	return tr
}

// NewSafeHTTPClient builds an SSRF-hardened *http.Client with redirects disabled and
// inherited environment proxies disabled.
func NewSafeHTTPClient(timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = defaultSafeClientTimeout
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: NewSafeTransport(nil),
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// ValidateSafeHTTPSURL validates an untrusted external HTTPS endpoint URL (such as a custom
// package registry, mirror, or release upload target). It enforces https scheme, rejects
// embedded userinfo, control/whitespace characters, localhost/local/internal domains,
// scoped IPv6 zone IDs, non-canonical numeric/hex IPv4 literals, and any literal IP address
// blocked by envelope.IsDisallowedDialIP.
func ValidateSafeHTTPSURL(raw string) (*url.URL, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, fmt.Errorf("URL must not be empty")
	}
	if strings.ContainsAny(trimmed, " \t\r\n") {
		return nil, fmt.Errorf("URL must not contain whitespace")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("invalid URL: %w", err)
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return nil, fmt.Errorf("URL scheme must be https (got %q)", u.Scheme)
	}
	if u.User != nil {
		return nil, fmt.Errorf("URL must not contain embedded credentials")
	}
	host := strings.TrimSpace(u.Hostname())
	if host == "" {
		return nil, fmt.Errorf("URL must specify a host")
	}
	if err := envelope.ValidateSafeHost(host); err != nil {
		return nil, err
	}
	return u, nil
}
