package authmw

import (
	"context"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dervgen/solum/core/netguard"
	"golang.org/x/sync/singleflight"
)

const (
	defaultJWKSRefreshInterval = 5 * time.Minute
	defaultJWKSMinReloadGap    = 10 * time.Second
	defaultEmptyJWKSCooldown   = 500 * time.Millisecond
	defaultJWKSHTTPTimeout     = 10 * time.Second
	maxJWKSBodyBytes           = 1 << 20 // 1 MiB
	maxNegativeKidCacheEntries = 1024
)

// JWKSOption configures a JWKSCache instance.
type JWKSOption func(*JWKSCache)

// WithRefreshInterval overrides the periodic JWKS refresh interval.
func WithRefreshInterval(d time.Duration) JWKSOption {
	return func(c *JWKSCache) {
		if d > 0 {
			c.refreshInterval = d
		}
	}
}

// WithMinReloadGap overrides the minimum cooldown between on-demand refreshes
// triggered by an unknown key ID (kid).
func WithMinReloadGap(d time.Duration) JWKSOption {
	return func(c *JWKSCache) {
		if d >= 0 {
			c.minReloadGap = d
		}
	}
}

// WithHTTPClient overrides the HTTP client used to fetch JWKS documents.
func WithHTTPClient(client *http.Client) JWKSOption {
	return func(c *JWKSCache) {
		if client != nil {
			c.client = client
		}
	}
}

// WithMaxStaleAge enables Stale-While-Revalidate degradation bounds on cached
// JWKS keys. When positive, keys older than RefreshInterval trigger a throttled
// refresh and remain servable on transient upstream failures until MaxStaleAge
// elapses, after which GetKey fails closed.
func WithMaxStaleAge(d time.Duration) JWKSOption {
	return func(c *JWKSCache) {
		if d > 0 {
			c.maxStaleAge = d
		}
	}
}

// WithClock overrides the clock used for cache freshness, MaxStaleAge, and
// negative-kid TTL checks (defaults to time.Now).
func WithClock(clock func() time.Time) JWKSOption {
	return func(c *JWKSCache) {
		if clock != nil {
			c.clock = clock
		}
	}
}

// WithSSRFPolicy overrides the default core/netguard SSRF policy applied to the
// JWKS HTTP client (which defaults to AllowPrivate: true while unconditionally
// blocking cloud metadata, link-local, multicast, and IPv6 transition ranges).
func WithSSRFPolicy(policy netguard.Policy) JWKSOption {
	return func(c *JWKSCache) {
		c.client = netguard.NewSafeHTTPClient(defaultJWKSHTTPTimeout, policy)
	}
}

// JWKSCache fetches and caches RSA public keys from an OIDC/OAuth2 JWKS endpoint.
// It supports lazy initial loading (resilient when Passport boots concurrently),
// throttled on-demand key rotation refresh on unknown kid, and deterministic
// background goroutine shutdown via Close.
//
// Concurrent on-demand refreshes are coalesced via singleflight to avoid
// thundering-herd JWKS fetches when many requests encounter an unknown kid
// simultaneously.
type JWKSCache struct {
	lastFetchAttempt time.Time
	lastSuccess      time.Time
	bgCtx            context.Context
	bgCancel         context.CancelFunc
	clock            func() time.Time
	client           *http.Client
	keys             map[string]*rsa.PublicKey
	unknownKids      map[string]time.Time
	stopCh           chan struct{}
	refreshGroup     singleflight.Group
	jwksURL          string
	refreshInterval  time.Duration
	maxStaleAge      time.Duration
	minReloadGap     time.Duration
	staleServeCount  atomic.Int64
	wg               sync.WaitGroup
	mu               sync.RWMutex
	closeOnce        sync.Once
	fetchMu          sync.Mutex
	staleDegraded    atomic.Bool
}

// NewJWKSCache creates a new JWKSCache for jwksURL, performs a best-effort
// initial fetch, and starts a background refresh goroutine. Call Close when
// shutting down to stop the background goroutine cleanly.
func NewJWKSCache(jwksURL string, opts ...JWKSOption) *JWKSCache {
	bgCtx, bgCancel := context.WithCancel(context.Background())
	c := &JWKSCache{
		bgCtx:           bgCtx,
		bgCancel:        bgCancel,
		clock:           time.Now,
		keys:            make(map[string]*rsa.PublicKey),
		unknownKids:     make(map[string]time.Time),
		client:          netguard.NewSafeHTTPClient(defaultJWKSHTTPTimeout, netguard.Policy{AllowPrivate: true}),
		stopCh:          make(chan struct{}),
		jwksURL:         jwksURL,
		refreshInterval: defaultJWKSRefreshInterval,
		minReloadGap:    defaultJWKSMinReloadGap,
	}
	for _, opt := range opts {
		opt(c)
	}
	if c.maxStaleAge > 0 && c.maxStaleAge < c.refreshInterval {
		c.maxStaleAge = c.refreshInterval
	}

	// Best-effort initial fetch; if the identity provider is temporarily
	// unreachable during simultaneous startup, GetKey will retry lazily.
	if err := c.Refresh(c.bgCtx); err != nil {
		slog.Debug("authmw initial jwks warmup deferred", "jwks_url", jwksURL, "error", err)
	}

	c.wg.Go(c.backgroundLoop)
	return c
}

// IsStaleDegraded reports whether the most recent stale-while-revalidate lookup
// served cached keys due to a transient upstream JWKS failure.
func (c *JWKSCache) IsStaleDegraded() bool {
	if c == nil {
		return false
	}
	return c.staleDegraded.Load()
}

// StaleServeCount returns the cumulative number of key lookups served via
// stale-while-revalidate degradation.
func (c *JWKSCache) StaleServeCount() int64 {
	if c == nil {
		return 0
	}
	return c.staleServeCount.Load()
}

func (c *JWKSCache) backgroundLoop() {
	ticker := time.NewTicker(c.refreshInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			if err := c.Refresh(c.bgCtx); err != nil && c.bgCtx.Err() == nil {
				slog.Warn("authmw periodic jwks refresh failed", "jwks_url", c.jwksURL, "error", err)
			}
		case <-c.stopCh:
			return
		}
	}
}

// Close stops the background refresh loop and waits for it to exit. Safe to call multiple times.
func (c *JWKSCache) Close() error {
	c.closeOnce.Do(func() {
		if c.bgCancel != nil {
			c.bgCancel()
		}
		close(c.stopCh)
	})
	c.wg.Wait()
	return nil
}

// GetKey resolves the RSA public key for kid. If kid is missing from the local
// cache (or the initial fetch failed at boot), GetKey performs a throttled
// on-demand refresh before returning an error, consulting a bounded negative-kid
// cache to prevent unknown-kid amplification. When WithMaxStaleAge is configured,
// cached keys older than RefreshInterval trigger a throttled refresh and fall
// back to stale-while-revalidate on transient upstream failures until MaxStaleAge
// expires.
func (c *JWKSCache) GetKey(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	if kid == "" {
		return nil, fmt.Errorf("missing kid header in RS256 token")
	}

	now := c.clock()
	c.mu.RLock()
	key := c.keys[kid]
	lastSuccess := c.lastSuccess
	lastAttempt := c.lastFetchAttempt
	negAt, negHit := c.unknownKids[kid]
	c.mu.RUnlock()

	if key != nil {
		if c.maxStaleAge <= 0 {
			return key, nil
		}
		age := now.Sub(lastSuccess)
		if !lastSuccess.IsZero() && age < c.refreshInterval {
			return key, nil
		}
		withinStale := !lastSuccess.IsZero() && age <= c.maxStaleAge
		inCooldown := !lastAttempt.IsZero() && c.minReloadGap > 0 && now.Sub(lastAttempt) < c.minReloadGap
		if withinStale && inCooldown {
			c.staleDegraded.Store(true)
			c.staleServeCount.Add(1)
			return key, nil
		}

		refErr := c.refreshThrottled(ctx)
		c.mu.RLock()
		refreshedKey := c.keys[kid]
		newLastSuccess := c.lastSuccess
		c.mu.RUnlock()

		if refErr == nil && !newLastSuccess.Equal(lastSuccess) {
			if refreshedKey == nil {
				return nil, fmt.Errorf("unknown JWK kid %q", kid)
			}
			return refreshedKey, nil
		}
		if refreshedKey != nil && !newLastSuccess.IsZero() && c.clock().Sub(newLastSuccess) <= c.maxStaleAge {
			c.staleDegraded.Store(true)
			c.staleServeCount.Add(1)
			return refreshedKey, nil
		}
		if refErr != nil {
			return nil, fmt.Errorf("jwks cache expired beyond max stale age (%v): %w", c.maxStaleAge, refErr)
		}
		return nil, fmt.Errorf("jwks cache expired beyond max stale age (%v)", c.maxStaleAge)
	}

	if negHit && c.minReloadGap > 0 && now.Sub(negAt) < c.minReloadGap {
		return nil, fmt.Errorf("unknown JWK kid %q", kid)
	}

	// Unknown kid or empty cache: attempt a throttled refresh.
	if err := c.refreshThrottled(ctx); err != nil {
		return nil, err
	}

	c.mu.Lock()
	key = c.keys[kid]
	if key == nil && c.minReloadGap > 0 {
		if len(c.unknownKids) >= maxNegativeKidCacheEntries {
			clear(c.unknownKids)
		}
		c.unknownKids[kid] = c.clock()
	}
	c.mu.Unlock()
	if key == nil {
		return nil, fmt.Errorf("unknown JWK kid %q", kid)
	}
	return key, nil
}

func (c *JWKSCache) refreshThrottled(_ context.Context) error {
	// Use singleflight to coalesce concurrent on-demand refreshes.
	// Bind to c.bgCtx (not the first caller's request ctx) with an explicit timeout
	// so caller cancellation does not abort a shared refresh while Close() still cancels it.
	_, err, _ := c.refreshGroup.Do("jwks_refresh", func() (any, error) {
		c.fetchMu.Lock()
		defer c.fetchMu.Unlock()

		c.mu.RLock()
		hasKeys := len(c.keys) > 0
		lastAttempt := c.lastFetchAttempt
		c.mu.RUnlock()

		cooldown := c.minReloadGap
		if !hasKeys && cooldown > defaultEmptyJWKSCooldown {
			cooldown = defaultEmptyJWKSCooldown
		}
		if !lastAttempt.IsZero() && c.clock().Sub(lastAttempt) < cooldown {
			return nil, nil
		}
		fetchCtx, cancel := context.WithTimeout(c.bgCtx, defaultJWKSHTTPTimeout)
		defer cancel()
		return nil, c.refreshLocked(fetchCtx)
	})
	return err
}

// Refresh forces an immediate JWKS fetch and atomically updates the cached key map.
func (c *JWKSCache) Refresh(ctx context.Context) error {
	c.fetchMu.Lock()
	defer c.fetchMu.Unlock()
	return c.refreshLocked(ctx)
}

func (c *JWKSCache) refreshLocked(ctx context.Context) error {
	c.mu.Lock()
	c.lastFetchAttempt = c.clock()
	c.mu.Unlock()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.jwksURL, http.NoBody)
	if err != nil {
		return fmt.Errorf("jwks create request: %w", err)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return fmt.Errorf("jwks fetch: %w", err)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("jwks fetch returned HTTP %d", resp.StatusCode)
	}

	var doc struct {
		Keys []struct {
			Kty string `json:"kty"`
			Kid string `json:"kid"`
			Use string `json:"use"`
			Alg string `json:"alg"`
			N   string `json:"n"`
			E   string `json:"e"`
		} `json:"keys"`
	}
	limited := io.LimitReader(resp.Body, maxJWKSBodyBytes)
	if err := json.NewDecoder(limited).Decode(&doc); err != nil {
		return fmt.Errorf("jwks decode: %w", err)
	}

	const minJWKSRSABits = 2048
	parsed := make(map[string]*rsa.PublicKey, len(doc.Keys))
	for _, k := range doc.Keys {
		if k.Kty != "RSA" || k.Kid == "" || (k.Use != "" && k.Use != "sig") {
			continue
		}
		if k.Alg != "" && k.Alg != "RS256" {
			continue
		}
		nBytes, err := base64.RawURLEncoding.DecodeString(k.N)
		if err != nil || len(nBytes) == 0 {
			continue
		}
		n := new(big.Int).SetBytes(nBytes)
		if n.Sign() <= 0 || n.BitLen() < minJWKSRSABits {
			continue
		}
		eBytes, err := base64.RawURLEncoding.DecodeString(k.E)
		if err != nil || len(eBytes) == 0 || len(eBytes) > 8 {
			continue
		}
		expVal := new(big.Int).SetBytes(eBytes).Int64()
		if expVal < 3 || expVal > 1<<31-1 || expVal%2 == 0 {
			continue
		}
		parsed[k.Kid] = &rsa.PublicKey{
			N: n,
			E: int(expVal),
		}
	}

	if len(parsed) == 0 {
		return fmt.Errorf("jwks response contained no valid RSA signing keys")
	}

	fetchedAt := c.clock()
	c.mu.Lock()
	c.keys = parsed
	c.lastSuccess = fetchedAt
	c.lastFetchAttempt = fetchedAt
	clear(c.unknownKids)
	c.mu.Unlock()
	c.staleDegraded.Store(false)
	return nil
}
