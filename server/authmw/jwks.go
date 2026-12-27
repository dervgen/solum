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
	bgCtx            context.Context
	bgCancel         context.CancelFunc
	client           *http.Client
	keys             map[string]*rsa.PublicKey
	stopCh           chan struct{}
	lastFetchAttempt time.Time
	refreshGroup     singleflight.Group
	jwksURL          string
	refreshInterval  time.Duration
	minReloadGap     time.Duration
	mu               sync.RWMutex
	fetchMu          sync.Mutex
	wg               sync.WaitGroup
	closeOnce        sync.Once
}

// NewJWKSCache creates a new JWKSCache for jwksURL, performs a best-effort
// initial fetch, and starts a background refresh goroutine. Call Close when
// shutting down to stop the background goroutine cleanly.
func NewJWKSCache(jwksURL string, opts ...JWKSOption) *JWKSCache {
	bgCtx, bgCancel := context.WithCancel(context.Background())
	c := &JWKSCache{
		bgCtx:           bgCtx,
		bgCancel:        bgCancel,
		keys:            make(map[string]*rsa.PublicKey),
		client:          netguard.NewSafeHTTPClient(defaultJWKSHTTPTimeout, netguard.Policy{AllowPrivate: true}),
		stopCh:          make(chan struct{}),
		jwksURL:         jwksURL,
		refreshInterval: defaultJWKSRefreshInterval,
		minReloadGap:    defaultJWKSMinReloadGap,
	}
	for _, opt := range opts {
		opt(c)
	}

	// Best-effort initial fetch; if the identity provider is temporarily
	// unreachable during simultaneous startup, GetKey will retry lazily.
	if err := c.Refresh(c.bgCtx); err != nil {
		slog.Debug("authmw initial jwks warmup deferred", "jwks_url", jwksURL, "error", err)
	}

	c.wg.Go(c.backgroundLoop)
	return c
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
// on-demand refresh before returning an error.
func (c *JWKSCache) GetKey(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	if kid == "" {
		return nil, fmt.Errorf("missing kid header in RS256 token")
	}

	c.mu.RLock()
	key := c.keys[kid]
	c.mu.RUnlock()
	if key != nil {
		return key, nil
	}

	// Unknown kid or empty cache: attempt a throttled refresh.
	if err := c.refreshThrottled(ctx); err != nil {
		return nil, err
	}

	c.mu.RLock()
	key = c.keys[kid]
	c.mu.RUnlock()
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
		c.mu.RUnlock()

		cooldown := c.minReloadGap
		if !hasKeys && cooldown > defaultEmptyJWKSCooldown {
			cooldown = defaultEmptyJWKSCooldown
		}
		if !c.lastFetchAttempt.IsZero() && time.Since(c.lastFetchAttempt) < cooldown {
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
	c.lastFetchAttempt = time.Now()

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

	c.mu.Lock()
	c.keys = parsed
	c.mu.Unlock()
	return nil
}
