package mcp

import (
	"context"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const (
	// DefaultJWKSRefreshInterval is the default fresh TTL for cached JWKS signing keys.
	DefaultJWKSRefreshInterval = 5 * time.Minute
	// DefaultJWKSMaxStaleAge bounds how long previously fetched JWKS keys remain usable
	// under stale-while-revalidate when upstream OIDC JWKS suffers transient 503/timeout
	// outages (FIND-254-11 / CHAOS-254-01).
	DefaultJWKSMaxStaleAge = 30 * time.Minute
	// DefaultJWKSMinRefreshCooldown rate-limits on-demand JWKS refreshes on unknown kid or failures.
	DefaultJWKSMinRefreshCooldown = 5 * time.Second
	// DefaultJWKSHTTPTimeout bounds outbound JWKS HTTP fetches.
	DefaultJWKSHTTPTimeout = 5 * time.Second
	// DefaultJWKSMaxBodyBytes caps JWKS responses at 1 MiB.
	DefaultJWKSMaxBodyBytes int64 = 1 << 20
	// MinJWKSRSABits enforces a minimum RSA public key modulus size of 2048 bits (NEG-254-03).
	MinJWKSRSABits = 2048

	maxNegativeKidCacheEntries = 1024
)

// JWKSProviderConfig configures a dynamic RFC 7517 RSA JWKS key provider.
type JWKSProviderConfig struct {
	HTTPClient         *http.Client
	Clock              func() time.Time
	JWKSURL            string
	RefreshInterval    time.Duration
	MaxStaleAge        time.Duration
	MinRefreshCooldown time.Duration
	MaxBodyBytes       int64
}

// JWKSKeyProvider fetches and caches RSA public keys from a remote /.well-known/jwks.json
// endpoint with stale-while-revalidate degradation, >=2048-bit RSA modulus validation,
// connection pooling, unknown-kid amplification protection, and zero background goroutines.
type JWKSKeyProvider struct {
	lastFetch          time.Time
	lastAttempt        time.Time
	clock              func() time.Time
	httpClient         *http.Client
	keys               map[string]*rsa.PublicKey
	unknownKids        map[string]time.Time
	singleKey          *rsa.PublicKey
	jwksURL            string
	refreshInterval    time.Duration
	maxStaleAge        time.Duration
	minRefreshCooldown time.Duration
	maxBodyBytes       int64
	staleServeCount    atomic.Int64
	keyCount           int
	mu                 sync.RWMutex
	fetchMu            sync.Mutex
	staleDegraded      atomic.Bool
}

// NewJWKSKeyProvider constructs a thread-safe JWKSKeyProvider without spawning background goroutines.
// When MinRefreshCooldown is zero, DefaultJWKSMinRefreshCooldown (5s) is used; a negative value
// disables cooldown rate-limiting (useful in deterministic rotation tests).
func NewJWKSKeyProvider(cfg JWKSProviderConfig) *JWKSKeyProvider {
	refreshInterval := cfg.RefreshInterval
	if refreshInterval <= 0 {
		refreshInterval = DefaultJWKSRefreshInterval
	}
	maxStaleAge := cfg.MaxStaleAge
	if maxStaleAge <= 0 {
		maxStaleAge = DefaultJWKSMaxStaleAge
	}
	if maxStaleAge < refreshInterval {
		maxStaleAge = refreshInterval
	}
	minCooldown := cfg.MinRefreshCooldown
	switch {
	case minCooldown == 0:
		minCooldown = DefaultJWKSMinRefreshCooldown
	case minCooldown < 0:
		minCooldown = 0
	}
	maxBody := cfg.MaxBodyBytes
	if maxBody <= 0 {
		maxBody = DefaultJWKSMaxBodyBytes
	}
	clock := cfg.Clock
	if clock == nil {
		clock = time.Now
	}
	httpClient := cfg.HTTPClient
	if httpClient == nil {
		transport := &http.Transport{
			MaxIdleConns:        16,
			MaxIdleConnsPerHost: 8,
			IdleConnTimeout:     60 * time.Second,
		}
		httpClient = &http.Client{
			Timeout:   DefaultJWKSHTTPTimeout,
			Transport: transport,
		}
	}
	return &JWKSKeyProvider{
		clock:              clock,
		httpClient:         httpClient,
		keys:               make(map[string]*rsa.PublicKey),
		unknownKids:        make(map[string]time.Time),
		jwksURL:            strings.TrimSpace(cfg.JWKSURL),
		refreshInterval:    refreshInterval,
		maxStaleAge:        maxStaleAge,
		minRefreshCooldown: minCooldown,
		maxBodyBytes:       maxBody,
	}
}

// CloseIdleConnections releases idle HTTP keep-alive connections held by the provider's transport.
func (p *JWKSKeyProvider) CloseIdleConnections() {
	if p != nil && p.httpClient != nil {
		p.httpClient.CloseIdleConnections()
	}
}

// IsStaleDegraded reports whether the last JWKS resolution fell back to stale-while-revalidate.
func (p *JWKSKeyProvider) IsStaleDegraded() bool {
	if p == nil {
		return false
	}
	return p.staleDegraded.Load()
}

// StaleServeCount returns the cumulative number of key lookups served via stale-while-revalidate.
func (p *JWKSKeyProvider) StaleServeCount() int64 {
	if p == nil {
		return 0
	}
	return p.staleServeCount.Load()
}

// HasUsableKeys reports whether the provider currently holds at least one valid RSA public key
// within MaxStaleAge, allowing /readyz probes to distinguish SWR degradation from total outage (R254R-03).
func (p *JWKSKeyProvider) HasUsableKeys() bool {
	if p == nil {
		return false
	}
	now := p.clock()
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.keyCount > 0 && !p.lastFetch.IsZero() && now.Sub(p.lastFetch) <= p.maxStaleAge
}

func (p *JWKSKeyProvider) upstreamFetchTimeout() time.Duration {
	if p != nil && p.httpClient != nil && p.httpClient.Timeout > 0 {
		return p.httpClient.Timeout
	}
	return DefaultJWKSHTTPTimeout
}

// ResolveKey returns the RSA public key matching kid (or the sole cached key if kid is empty).
// On cache miss, expiry, or unknown kid, it performs a rate-limited synchronous refresh and
// gracefully serves cached keys within MaxStaleAge if upstream JWKS is transiently unavailable.
func (p *JWKSKeyProvider) ResolveKey(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	if p == nil || p.jwksURL == "" {
		return nil, fmt.Errorf("%w: jwks provider not configured", ErrUnauthorized)
	}
	kid = strings.TrimSpace(kid)

	now := p.clock()
	p.mu.RLock()
	fresh := !p.lastFetch.IsZero() && now.Sub(p.lastFetch) < p.refreshInterval
	if fresh {
		if key := p.lookupLocked(kid); key != nil {
			p.mu.RUnlock()
			return key, nil
		}
		if kid != "" && p.minRefreshCooldown > 0 {
			if negAt, exists := p.unknownKids[kid]; exists && now.Sub(negAt) < p.minRefreshCooldown {
				p.mu.RUnlock()
				return nil, fmt.Errorf("%w: unknown jwk kid %q", ErrUnauthorized, kid)
			}
		}
	} else {
		// Lock-free RLock SWR fast-path while in refresh cooldown so 503 outages never
		// serialize all verification traffic behind global fetchMu (R254R-05 / CHAOS-254R-01).
		inCooldown := !p.lastAttempt.IsZero() && p.minRefreshCooldown > 0 && now.Sub(p.lastAttempt) < p.minRefreshCooldown
		if inCooldown {
			if key := p.lookupLocked(kid); key != nil && !p.lastFetch.IsZero() && now.Sub(p.lastFetch) <= p.maxStaleAge {
				p.mu.RUnlock()
				p.staleDegraded.Store(true)
				p.staleServeCount.Add(1)
				return key, nil
			}
		}
	}
	p.mu.RUnlock()

	p.fetchMu.Lock()
	defer p.fetchMu.Unlock()

	now = p.clock()
	p.mu.RLock()
	fresh = !p.lastFetch.IsZero() && now.Sub(p.lastFetch) < p.refreshInterval
	if fresh {
		if key := p.lookupLocked(kid); key != nil {
			p.mu.RUnlock()
			return key, nil
		}
	}
	inCooldown := !p.lastAttempt.IsZero() && p.minRefreshCooldown > 0 && now.Sub(p.lastAttempt) < p.minRefreshCooldown
	cachedKey := p.lookupLocked(kid)
	staleUsable := cachedKey != nil && !p.lastFetch.IsZero() && now.Sub(p.lastFetch) <= p.maxStaleAge
	p.mu.RUnlock()

	if inCooldown {
		if staleUsable {
			if !fresh {
				p.staleDegraded.Store(true)
				p.staleServeCount.Add(1)
			}
			return cachedKey, nil
		}
		return nil, fmt.Errorf("%w: unknown jwk kid %q", ErrUnauthorized, kid)
	}

	// Detach upstream JWKS fetch from short-lived caller cancellation so an already-expiring
	// request cannot poison the shared global refresh cooldown (R254R-05).
	if ctx.Err() != nil {
		if staleUsable {
			p.staleDegraded.Store(true)
			p.staleServeCount.Add(1)
			return cachedKey, nil
		}
		return nil, fmt.Errorf("%w: refresh jwks: %w", ErrUnauthorized, ctx.Err())
	}
	fetchCtx, cancelFetch := context.WithTimeout(context.Background(), p.upstreamFetchTimeout())
	err := p.fetchLocked(fetchCtx)
	cancelFetch()
	if err != nil {
		if staleUsable {
			p.staleDegraded.Store(true)
			p.staleServeCount.Add(1)
			return cachedKey, nil
		}
		return nil, fmt.Errorf("%w: refresh jwks: %w", ErrUnauthorized, err)
	}

	p.mu.Lock()
	key := p.lookupLocked(kid)
	if key == nil && kid != "" && p.minRefreshCooldown > 0 {
		if len(p.unknownKids) >= maxNegativeKidCacheEntries {
			clear(p.unknownKids)
		}
		p.unknownKids[kid] = p.clock()
	}
	p.mu.Unlock()

	if key == nil {
		return nil, fmt.Errorf("%w: unknown jwk kid %q", ErrUnauthorized, kid)
	}
	return key, nil
}

// Refresh forces a synchronous fetch of the remote JWKS document, bypassing the cooldown timer.
func (p *JWKSKeyProvider) Refresh(ctx context.Context) error {
	if p == nil || p.jwksURL == "" {
		return errors.New("jwks provider not configured")
	}
	p.fetchMu.Lock()
	defer p.fetchMu.Unlock()
	return p.fetchLocked(ctx)
}

func (p *JWKSKeyProvider) lookupLocked(kid string) *rsa.PublicKey {
	if kid != "" {
		return p.keys[kid]
	}
	if p.keyCount == 1 {
		return p.singleKey
	}
	return nil
}

type jwksDocument struct {
	Keys []jwkEntry `json:"keys"`
}

type jwkEntry struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	N   string `json:"n"`
	E   string `json:"e"`
}

func (p *JWKSKeyProvider) fetchLocked(ctx context.Context) error {
	attemptAt := p.clock()
	p.mu.Lock()
	p.lastAttempt = attemptAt
	p.mu.Unlock()

	parsedURL, err := url.Parse(p.jwksURL)
	if err != nil || (parsedURL.Scheme != schemeHTTP && parsedURL.Scheme != schemeHTTPS) || parsedURL.Host == "" {
		return fmt.Errorf("invalid jwks url %q", p.jwksURL)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, parsedURL.String(), http.NoBody) //nolint:gosec // G704: JWKS URL is operator-configured and validated to http/https above
	if err != nil {
		return fmt.Errorf("build jwks request: %w", err)
	}
	req.Header.Set("Accept", contentTypeJSON)

	//nolint:gosec // JWKS URL is operator-configured and validated to http/https above.
	resp, err := p.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("fetch jwks: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		if _, drainErr := io.Copy(io.Discard, io.LimitReader(resp.Body, 4096)); drainErr != nil {
			slog.Debug("drain jwks error response body", "error", drainErr)
		}
		return fmt.Errorf("jwks endpoint returned status %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, p.maxBodyBytes+1))
	if err != nil {
		return fmt.Errorf("read jwks body: %w", err)
	}
	if int64(len(body)) > p.maxBodyBytes {
		return fmt.Errorf("jwks body exceeds %d byte limit", p.maxBodyBytes)
	}

	var doc jwksDocument
	if err := json.Unmarshal(body, &doc); err != nil {
		return fmt.Errorf("decode jwks json: %w", err)
	}

	parsedKeys := make(map[string]*rsa.PublicKey, len(doc.Keys))
	var single *rsa.PublicKey
	count := 0
	for _, entry := range doc.Keys {
		pub, ok := parseRSAPublicJWK(entry)
		if !ok {
			continue
		}
		count++
		if count == 1 {
			single = pub
		} else {
			single = nil
		}
		if kid := strings.TrimSpace(entry.Kid); kid != "" {
			parsedKeys[kid] = pub
		}
	}
	if count == 0 {
		return errors.New("jwks document contains no valid RS256 RSA signing keys")
	}

	fetchedAt := p.clock()
	p.mu.Lock()
	p.keys = parsedKeys
	p.singleKey = single
	p.keyCount = count
	p.lastFetch = fetchedAt
	p.lastAttempt = fetchedAt
	clear(p.unknownKids)
	p.mu.Unlock()
	p.staleDegraded.Store(false)
	return nil
}

func parseRSAPublicJWK(entry jwkEntry) (*rsa.PublicKey, bool) {
	if entry.Kty != "RSA" {
		return nil, false
	}
	if entry.Use != "" && entry.Use != "sig" {
		return nil, false
	}
	if entry.Alg != "" && entry.Alg != jwt.SigningMethodRS256.Alg() {
		return nil, false
	}
	nRaw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(strings.TrimSpace(entry.N), "="))
	if err != nil || len(nRaw) == 0 {
		return nil, false
	}
	eRaw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(strings.TrimSpace(entry.E), "="))
	if err != nil || len(eRaw) == 0 || len(eRaw) > 8 {
		return nil, false
	}
	n := new(big.Int).SetBytes(nRaw)
	if n.Sign() <= 0 || n.BitLen() < MinJWKSRSABits {
		return nil, false
	}
	eBig := new(big.Int).SetBytes(eRaw)
	if !eBig.IsUint64() {
		return nil, false
	}
	eVal := eBig.Uint64()
	if eVal < 3 || eVal > 1<<31-1 {
		return nil, false
	}
	return &rsa.PublicKey{
		N: n,
		E: int(eVal),
	}, true
}
