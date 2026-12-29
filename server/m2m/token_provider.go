// Package m2m provides an OAuth2 client_credentials outbound token provider
// with in-memory caching, singleflight coalescing, proactive refresh, and an
// http.RoundTripper wrapper for injecting bearer authorization headers.
package m2m

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/dervgen/solum/core/netguard"
	"golang.org/x/sync/singleflight"
)

const (
	// DefaultRefreshMargin is the default lead time before expiry at which
	// a cached access token is proactively refreshed.
	DefaultRefreshMargin = 60 * time.Second

	defaultHTTPTimeout    = 10 * time.Second
	defaultFallbackExpiry = 5 * time.Minute
	maxTokenResponseBytes = 1 << 20 // 1 MiB
	flightKey             = "refresh"
)

var (
	// ErrInvalidConfig indicates missing or malformed token provider configuration.
	ErrInvalidConfig = errors.New("m2m: invalid configuration")
	// ErrTokenFetch indicates failure obtaining an access token from the token endpoint.
	ErrTokenFetch = errors.New("m2m: token fetch failed")
)

// Config configures an OAuth2 client_credentials outbound TokenProvider.
type Config struct {
	HTTPClient    *http.Client
	Clock         func() time.Time
	TokenURL      string
	ClientID      string
	ClientSecret  string
	Audience      string
	Scopes        []string
	RefreshMargin time.Duration
}

// TokenProvider acquires, caches, and proactively refreshes OAuth2
// client_credentials access tokens for outbound service-to-service requests.
type TokenProvider struct {
	httpClient    *http.Client
	clock         func() time.Time
	expiresAt     time.Time
	flight        singleflight.Group
	tokenURL      string
	redactedURL   string
	clientID      string
	clientSecret  string
	audience      string
	scope         string
	accessToken   string
	refreshMargin time.Duration
	mu            sync.RWMutex
}

type tokenResponse struct {
	AccessToken      string `json:"access_token"`
	TokenType        string `json:"token_type"`
	Error            string `json:"error"`
	ErrorDescription string `json:"error_description"`
	ExpiresIn        int64  `json:"expires_in"`
}

// NewTokenProvider validates cfg and returns an OAuth2 client_credentials
// TokenProvider without spawning background goroutines.
func NewTokenProvider(cfg Config) (*TokenProvider, error) {
	tokenURL := strings.TrimSpace(cfg.TokenURL)
	if tokenURL == "" {
		return nil, fmt.Errorf("m2m: token_url is required: %w", ErrInvalidConfig)
	}
	redacted := netguard.RedactURL(tokenURL)
	parsedURL, err := url.Parse(tokenURL)
	if err != nil || !parsedURL.IsAbs() || parsedURL.Hostname() == "" {
		return nil, fmt.Errorf("m2m: invalid token_url %q: %w", redacted, ErrInvalidConfig)
	}
	scheme := strings.ToLower(parsedURL.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, fmt.Errorf("m2m: unsupported token_url scheme %q for %q: %w", parsedURL.Scheme, redacted, ErrInvalidConfig)
	}

	clientID := strings.TrimSpace(cfg.ClientID)
	if clientID == "" {
		return nil, fmt.Errorf("m2m: client_id is required: %w", ErrInvalidConfig)
	}
	if strings.TrimSpace(cfg.ClientSecret) == "" {
		return nil, fmt.Errorf("m2m: client_secret is required: %w", ErrInvalidConfig)
	}

	httpClient := cfg.HTTPClient
	if httpClient == nil {
		httpClient = netguard.NewSafeHTTPClient(defaultHTTPTimeout, netguard.Policy{AllowPrivate: true})
	}
	clock := cfg.Clock
	if clock == nil {
		clock = time.Now
	}
	refreshMargin := cfg.RefreshMargin
	if refreshMargin <= 0 {
		refreshMargin = DefaultRefreshMargin
	}

	cleanScopes := make([]string, 0, len(cfg.Scopes))
	for _, s := range cfg.Scopes {
		if trimmed := strings.TrimSpace(s); trimmed != "" {
			cleanScopes = append(cleanScopes, trimmed)
		}
	}

	return &TokenProvider{
		httpClient:    httpClient,
		clock:         clock,
		tokenURL:      tokenURL,
		redactedURL:   redacted,
		clientID:      clientID,
		clientSecret:  cfg.ClientSecret,
		audience:      strings.TrimSpace(cfg.Audience),
		scope:         strings.Join(cleanScopes, " "),
		refreshMargin: refreshMargin,
	}, nil
}

// Token returns a valid cached access token or fetches a fresh one from the
// configured token endpoint, coalescing concurrent refreshes via singleflight
// and proactively refreshing when within RefreshMargin of expiry.
func (p *TokenProvider) Token(ctx context.Context) (string, error) {
	if p == nil {
		return "", fmt.Errorf("m2m: nil token provider: %w", ErrInvalidConfig)
	}
	if ctx == nil {
		ctx = context.Background()
	}

	now := p.clock()
	p.mu.RLock()
	if p.isFreshLocked(now) {
		tok := p.accessToken
		p.mu.RUnlock()
		return tok, nil
	}
	p.mu.RUnlock()

	if err := ctx.Err(); err != nil {
		return "", fmt.Errorf("m2m: token request canceled: %w", err)
	}

	timeout := defaultHTTPTimeout
	if p.httpClient != nil && p.httpClient.Timeout > 0 {
		timeout = p.httpClient.Timeout
	}

	ch := p.flight.DoChan(flightKey, func() (any, error) {
		checkNow := p.clock()
		p.mu.RLock()
		if p.isFreshLocked(checkNow) {
			tok := p.accessToken
			p.mu.RUnlock()
			return tok, nil
		}
		p.mu.RUnlock()

		fetchCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
		defer cancel()

		tok, expiresAt, fetchErr := p.fetchToken(fetchCtx)
		if fetchErr != nil {
			return "", fetchErr
		}

		p.mu.Lock()
		p.accessToken = tok
		p.expiresAt = expiresAt
		p.mu.Unlock()
		return tok, nil
	})

	select {
	case <-ctx.Done():
		return "", fmt.Errorf("m2m: token wait canceled: %w", ctx.Err())
	case res := <-ch:
		if res.Err != nil {
			return "", res.Err
		}
		tok, ok := res.Val.(string)
		if !ok {
			return "", fmt.Errorf("m2m: unexpected token value type %T: %w", res.Val, ErrTokenFetch)
		}
		return tok, nil
	}
}

func (p *TokenProvider) isFreshLocked(now time.Time) bool {
	if p.accessToken == "" {
		return false
	}
	return now.Before(p.expiresAt.Add(-p.refreshMargin))
}

func (p *TokenProvider) fetchToken(ctx context.Context) (string, time.Time, error) {
	fetchedAt := p.clock()

	form := url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {p.clientID},
		"client_secret": {p.clientSecret},
	}
	if p.scope != "" {
		form.Set("scope", p.scope)
	}
	if p.audience != "" {
		form.Set("audience", p.audience)
		form.Set("resource", p.audience)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", time.Time{}, fmt.Errorf("m2m: build token request for %s: %w: %w", p.redactedURL, unwrapURLError(err), ErrTokenFetch)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("m2m: post token endpoint %s: %w: %w", p.redactedURL, unwrapURLError(err), ErrTokenFetch)
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxTokenResponseBytes+1))
	if err != nil {
		return "", time.Time{}, fmt.Errorf("m2m: read token response from %s: %w: %w", p.redactedURL, err, ErrTokenFetch)
	}
	if len(body) > maxTokenResponseBytes {
		return "", time.Time{}, fmt.Errorf("m2m: token response from %s exceeds %d bytes: %w", p.redactedURL, maxTokenResponseBytes, ErrTokenFetch)
	}

	var parsed tokenResponse
	unmarshalErr := json.Unmarshal(body, &parsed)
	if resp.StatusCode != http.StatusOK {
		if unmarshalErr == nil && parsed.Error != "" {
			if parsed.ErrorDescription != "" {
				return "", time.Time{}, fmt.Errorf("m2m: token endpoint %s returned %d (%s: %s): %w",
					p.redactedURL, resp.StatusCode, parsed.Error, parsed.ErrorDescription, ErrTokenFetch)
			}
			return "", time.Time{}, fmt.Errorf("m2m: token endpoint %s returned %d (%s): %w",
				p.redactedURL, resp.StatusCode, parsed.Error, ErrTokenFetch)
		}
		return "", time.Time{}, fmt.Errorf("m2m: token endpoint %s returned http %d: %w",
			p.redactedURL, resp.StatusCode, ErrTokenFetch)
	}
	if unmarshalErr != nil {
		return "", time.Time{}, fmt.Errorf("m2m: decode token response from %s: %w: %w",
			p.redactedURL, unmarshalErr, ErrTokenFetch)
	}

	accessToken := strings.TrimSpace(parsed.AccessToken)
	if accessToken == "" {
		return "", time.Time{}, fmt.Errorf("m2m: token endpoint %s returned empty access_token: %w",
			p.redactedURL, ErrTokenFetch)
	}

	ttl := defaultFallbackExpiry
	if parsed.ExpiresIn > 0 {
		ttl = time.Duration(parsed.ExpiresIn) * time.Second
	}
	return accessToken, fetchedAt.Add(ttl), nil
}

func unwrapURLError(err error) error {
	var urlErr *url.Error
	if errors.As(err, &urlErr) && urlErr.Err != nil {
		return urlErr.Err
	}
	return err
}

// Transport wraps base (or http.DefaultTransport when nil) in an
// http.RoundTripper that clones each outbound request and injects an
// Authorization: Bearer <token> header obtained from p.
func (p *TokenProvider) Transport(base http.RoundTripper) http.RoundTripper {
	if base == nil {
		base = http.DefaultTransport
	}
	return &bearerRoundTripper{
		base:     base,
		provider: p,
	}
}

type bearerRoundTripper struct {
	base     http.RoundTripper
	provider *TokenProvider
}

// RoundTrip acquires an access token, clones req, attaches the Bearer header,
// and forwards the cloned request to the wrapped RoundTripper.
func (t *bearerRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if req == nil {
		return nil, errors.New("m2m: nil http request")
	}
	tok, err := t.provider.Token(req.Context())
	if err != nil {
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, err
	}
	cloned := req.Clone(req.Context())
	if cloned.Header == nil {
		cloned.Header = make(http.Header)
	}
	cloned.Header.Set("Authorization", "Bearer "+tok)
	return t.base.RoundTrip(cloned)
}

// Unwrap returns the underlying http.RoundTripper.
func (t *bearerRoundTripper) Unwrap() http.RoundTripper {
	if t == nil {
		return nil
	}
	return t.base
}

// CloseIdleConnections forwards idle connection cleanup to the underlying transport.
func (t *bearerRoundTripper) CloseIdleConnections() {
	if t == nil || t.base == nil {
		return
	}
	if closer, ok := t.base.(interface{ CloseIdleConnections() }); ok {
		closer.CloseIdleConnections()
	}
}
