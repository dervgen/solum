package authmw

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestJWKSCache_LifecycleNoGoroutineLeak(t *testing.T) {
	key1, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}

	var currentKid atomic.Value
	currentKid.Store("kid-1")

	srv := startJWKSServer(t, &currentKid, map[string]*rsa.PublicKey{
		"kid-1": &key1.PublicKey,
	})
	defer srv.Close()

	cache := NewJWKSCache(srv.URL, WithRefreshInterval(10*time.Millisecond))
	got, err := cache.GetKey(t.Context(), "kid-1")
	if err != nil {
		t.Fatalf("GetKey failed: %v", err)
	}
	if got.N.Cmp(key1.N) != 0 {
		t.Fatal("returned RSA modulus mismatch")
	}

	// Double Close must be safe and wait for backgroundLoop exit (verified by goleak TestMain).
	if err := cache.Close(); err != nil {
		t.Fatalf("first Close failed: %v", err)
	}
	if err := cache.Close(); err != nil {
		t.Fatalf("second Close failed: %v", err)
	}
}

func TestJWKSCache_EmptyKeysPreservesExistingAndCloseCancelsSlowFetch(t *testing.T) {
	key1, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}

	var mode atomic.Int32
	slowEntered := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch mode.Load() {
		case 1:
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"keys":[]}`))
		case 2:
			select {
			case <-slowEntered:
			default:
				close(slowEntered)
			}
			select {
			case <-time.After(5 * time.Second):
			case <-r.Context().Done():
			}
		default:
			eBytes := big.NewInt(int64(key1.PublicKey.E)).Bytes()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"keys": []map[string]any{{
					"kty": "RSA", "kid": "kid-1", "use": "sig", "alg": "RS256",
					"n": base64.RawURLEncoding.EncodeToString(key1.N.Bytes()),
					"e": base64.RawURLEncoding.EncodeToString(eBytes),
				}},
			})
		}
	}))
	defer srv.Close()

	cache := NewJWKSCache(srv.URL, WithRefreshInterval(20*time.Millisecond), WithMinReloadGap(0))
	if _, err := cache.GetKey(t.Context(), "kid-1"); err != nil {
		t.Fatalf("initial GetKey failed: %v", err)
	}

	// Empty {"keys":[]} response must preserve prior valid cached keys.
	mode.Store(1)
	if refErr := cache.Refresh(t.Context()); refErr == nil {
		t.Fatal("expected Refresh error on empty JWKS keys")
	}
	got, err := cache.GetKey(t.Context(), "kid-1")
	if err != nil || got.N.Cmp(key1.N) != 0 {
		t.Fatalf("expected preserved key-1 after empty refresh, got err=%v", err)
	}

	// Slow hanging HTTP fetch must abort promptly when Close is called.
	mode.Store(2)
	select {
	case <-slowEntered:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for slow background refresh")
	}
	startClose := time.Now()
	_ = cache.Close()
	if elapsed := time.Since(startClose); elapsed > time.Second {
		t.Fatalf("Close stalled %v waiting for hung refresh", elapsed)
	}
}

func TestClaims_NormalizeSpaceDelimitedScope(t *testing.T) {
	c := &Claims{Scope: "openid services.kalpa services.kalpa"}
	c.Normalize()
	if !c.HasScope("services.kalpa") || len(c.Scopes) != 2 {
		t.Fatalf("expected deduplicated parsed scopes, got %v", c.Scopes)
	}
}

func makeJWKSEntry(kid string, pub *rsa.PublicKey) map[string]any {
	return map[string]any{
		"kty": "RSA",
		"use": "sig",
		"alg": "RS256",
		"kid": kid,
		"n":   base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
		"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
	}
}

func signRS256TestToken(t *testing.T, priv *rsa.PrivateKey, kid string, claims Claims) string {
	t.Helper()
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	if kid != "" {
		tok.Header["kid"] = kid
	}
	signed, err := tok.SignedString(priv)
	if err != nil {
		t.Fatalf("sign RS256 token: %v", err)
	}
	return signed
}

func TestJWKSCache_ConcurrentRefreshAndVerificationRace(t *testing.T) {
	key1, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key1: %v", err)
	}
	key2, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key2: %v", err)
	}

	// Serve both kid-1 and kid-2 during overlap, or switch atomically under load.
	var phase atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		var keys []map[string]any
		switch phase.Load() {
		case 0:
			keys = []map[string]any{makeJWKSEntry("kid-1", &key1.PublicKey)}
		case 1:
			keys = []map[string]any{
				makeJWKSEntry("kid-1", &key1.PublicKey),
				makeJWKSEntry("kid-2", &key2.PublicKey),
			}
		default:
			keys = []map[string]any{makeJWKSEntry("kid-2", &key2.PublicKey)}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": keys})
	}))
	defer srv.Close()

	cache := NewJWKSCache(
		srv.URL,
		WithHTTPClient(srv.Client()),
		WithRefreshInterval(5*time.Millisecond),
		WithMinReloadGap(0),
	)
	defer func() { _ = cache.Close() }()

	auth := NewAuthenticator(Config{
		JWKS:     cache,
		Issuer:   "https://idp.example.com",
		Audience: "example-service",
	})
	defer auth.Close()

	now := time.Now().UTC()
	baseClaims := Claims{
		Subject: "user-race",
		Type:    PrincipalTypeUser,
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    "https://idp.example.com",
			Subject:   "user-race",
			Audience:  jwt.ClaimStrings{"example-service"},
			ExpiresAt: jwt.NewNumericDate(now.Add(time.Hour)),
			IssuedAt:  jwt.NewNumericDate(now),
		},
	}
	tok1 := signRS256TestToken(t, key1, "kid-1", baseClaims)
	tok2 := signRS256TestToken(t, key2, "kid-2", baseClaims)

	// Switch to overlap phase so both kid-1 and kid-2 remain valid while concurrent
	// readers, verifiers, and explicit refreshers hammer the cache simultaneously.
	phase.Store(1)
	if err := cache.Refresh(t.Context()); err != nil {
		t.Fatalf("overlap Refresh failed: %v", err)
	}

	const workers = 24
	const iterations = 40
	start := make(chan struct{})
	var wg sync.WaitGroup
	errCh := make(chan error, workers*iterations)

	for i := range workers {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			<-start
			ctx := context.Background()
			for j := range iterations {
				switch (id + j) % 3 {
				case 0:
					if _, scheme, verifyErr := auth.VerifyToken(ctx, tok1); verifyErr != nil || scheme != "rs256" {
						errCh <- verifyErr
						return
					}
				case 1:
					if _, scheme, verifyErr := auth.VerifyToken(ctx, tok2); verifyErr != nil || scheme != "rs256" {
						errCh <- verifyErr
						return
					}
				default:
					if refreshErr := cache.Refresh(ctx); refreshErr != nil {
						errCh <- refreshErr
						return
					}
				}
			}
		}(i)
	}

	close(start)
	wg.Wait()
	close(errCh)

	for runErr := range errCh {
		t.Fatalf("concurrent refresh/verify race failure: %v", runErr)
	}

	// Rotate exclusively to kid-2 and verify kid-1 fails closed while kid-2 stays valid.
	phase.Store(2)
	if err := cache.Refresh(t.Context()); err != nil {
		t.Fatalf("phase 2 Refresh failed: %v", err)
	}
	if _, _, err := auth.VerifyToken(t.Context(), tok1); err == nil {
		t.Fatal("expected rotated-out kid-1 token to fail closed")
	}
	if _, scheme, err := auth.VerifyToken(t.Context(), tok2); err != nil || scheme != "rs256" {
		t.Fatalf("expected active kid-2 token to verify, got scheme=%q err=%v", scheme, err)
	}
}

func TestJWKSCache_SingleflightCoalescesConcurrentUnknownKidRefresh(t *testing.T) {
	key1, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key1: %v", err)
	}
	key2, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key2: %v", err)
	}

	var rotated atomic.Bool
	var rotatedFetches atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if !rotated.Load() {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"keys": []map[string]any{makeJWKSEntry("kid-1", &key1.PublicKey)},
			})
			return
		}
		rotatedFetches.Add(1)
		time.Sleep(30 * time.Millisecond)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]any{makeJWKSEntry("kid-2", &key2.PublicKey)},
		})
	}))
	defer srv.Close()

	cache := NewJWKSCache(
		srv.URL,
		WithHTTPClient(srv.Client()),
		WithRefreshInterval(time.Hour),
		WithMinReloadGap(0),
	)
	defer func() { _ = cache.Close() }()

	rotated.Store(true)

	const callers = 32
	start := make(chan struct{})
	var wg sync.WaitGroup
	var successCount atomic.Int32

	for range callers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			pub, getErr := cache.GetKey(context.Background(), "kid-2")
			if getErr == nil && pub != nil && pub.N.Cmp(key2.N) == 0 {
				successCount.Add(1)
			}
		}()
	}

	close(start)
	wg.Wait()

	if got := successCount.Load(); got != callers {
		t.Fatalf("expected all %d concurrent GetKey callers to succeed, got %d", callers, got)
	}
	if fetches := rotatedFetches.Load(); fetches > 2 {
		t.Fatalf("expected singleflight to coalesce thundering-herd refresh (<=2 fetches), got %d", fetches)
	}
}

func TestJWKSCache_EmptyAndMalformedResponsesFailClosed(t *testing.T) {
	key1, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	validN := base64.RawURLEncoding.EncodeToString(key1.N.Bytes())

	cases := []struct {
		name   string
		status int
		body   string
	}{
		{
			name:   "empty_key_set",
			status: http.StatusOK,
			body:   `{"keys":[]}`,
		},
		{
			name:   "malformed_json",
			status: http.StatusOK,
			body:   `{"keys":[{broken`,
		},
		{
			name:   "http_500_error",
			status: http.StatusInternalServerError,
			body:   `internal error`,
		},
		{
			name:   "http_503_unavailable",
			status: http.StatusServiceUnavailable,
			body:   `service unavailable`,
		},
		{
			name:   "non_rsa_key_only",
			status: http.StatusOK,
			body:   `{"keys":[{"kty":"EC","kid":"kid-1","use":"sig","crv":"P-256"}]}`,
		},
		{
			name:   "non_signing_use_enc",
			status: http.StatusOK,
			body:   `{"keys":[{"kty":"RSA","kid":"kid-1","use":"enc","n":"` + validN + `","e":"AQAB"}]}`,
		},
		{
			name:   "missing_kid_in_jwk",
			status: http.StatusOK,
			body:   `{"keys":[{"kty":"RSA","use":"sig","n":"` + validN + `","e":"AQAB"}]}`,
		},
		{
			name:   "invalid_base64_modulus",
			status: http.StatusOK,
			body:   `{"keys":[{"kty":"RSA","kid":"kid-1","use":"sig","n":"!!!invalid!!!","e":"AQAB"}]}`,
		},
		{
			name:   "invalid_exponent_one",
			status: http.StatusOK,
			body:   `{"keys":[{"kty":"RSA","kid":"kid-1","use":"sig","n":"` + validN + `","e":"AQ"}]}`,
		},
		{
			name:   "invalid_exponent_zero",
			status: http.StatusOK,
			body:   `{"keys":[{"kty":"RSA","kid":"kid-1","use":"sig","n":"` + validN + `","e":"AA"}]}`,
		},
	}

	now := time.Now().UTC()
	signedTok := signRS256TestToken(t, key1, "kid-1", Claims{
		Subject: "user-cold",
		Type:    PrincipalTypeUser,
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(now.Add(time.Hour)),
			IssuedAt:  jwt.NewNumericDate(now),
		},
	})

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()

			cache := NewJWKSCache(
				srv.URL,
				WithHTTPClient(srv.Client()),
				WithRefreshInterval(time.Hour),
				WithMinReloadGap(0),
			)
			defer func() { _ = cache.Close() }()

			if refreshErr := cache.Refresh(t.Context()); refreshErr == nil {
				t.Fatalf("expected Refresh error on %s", tc.name)
			}
			if key, keyErr := cache.GetKey(t.Context(), "kid-1"); keyErr == nil || key != nil {
				t.Fatalf("expected GetKey fail-closed on %s, got key=%v err=%v", tc.name, key, keyErr)
			}

			auth := NewAuthenticator(Config{JWKS: cache})
			defer auth.Close()
			if claims, _, verErr := auth.VerifyToken(t.Context(), signedTok); verErr == nil || claims != nil {
				t.Fatalf("expected VerifyToken fail-closed on %s, got claims=%+v err=%v", tc.name, claims, verErr)
			}
		})
	}

	// Empty kid lookup must fail closed without contacting the remote JWKS server.
	var emptyKidHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		emptyKidHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]any{makeJWKSEntry("kid-1", &key1.PublicKey)},
		})
	}))
	defer srv.Close()

	cache := NewJWKSCache(srv.URL, WithHTTPClient(srv.Client()), WithRefreshInterval(time.Hour))
	defer func() { _ = cache.Close() }()
	beforeHits := emptyKidHits.Load()
	if _, err := cache.GetKey(t.Context(), ""); err == nil {
		t.Fatal("expected error for empty kid")
	}
	if emptyKidHits.Load() != beforeHits {
		t.Fatal("empty kid lookup should fail closed locally without refetching JWKS")
	}
}

func TestJWKSCache_NEG34002_RejectsSub2048BitRSAKey(t *testing.T) {
	weakKey, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatalf("generate weak RSA key: %v", err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]any{makeJWKSEntry("weak-1024", &weakKey.PublicKey)},
		})
	}))
	defer srv.Close()

	cache := NewJWKSCache(srv.URL, WithHTTPClient(srv.Client()), WithRefreshInterval(time.Hour))
	defer func() { _ = cache.Close() }()

	if err := cache.Refresh(t.Context()); err == nil {
		t.Fatal("expected Refresh to reject JWKS containing only a 1024-bit RSA key")
	}
	if _, err := cache.GetKey(t.Context(), "weak-1024"); err == nil {
		t.Fatal("expected GetKey to reject 1024-bit RSA key")
	}
}

func TestJWKSCache_MaxStaleAge_StaleWhileRevalidateAndExpiry(t *testing.T) {
	key1, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}

	var failUpstream atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if failUpstream.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]any{makeJWKSEntry("kid-1", &key1.PublicKey)},
		})
	}))
	defer srv.Close()

	var clockMu sync.Mutex
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		now = now.Add(d)
		clockMu.Unlock()
	}

	cache := NewJWKSCache(
		srv.URL,
		WithHTTPClient(srv.Client()),
		WithRefreshInterval(time.Hour), // avoid background ticker racing fake clock
		WithMaxStaleAge(2*time.Hour),
		WithMinReloadGap(10*time.Second),
		WithClock(clock),
	)
	defer func() { _ = cache.Close() }()

	if pub, getErr := cache.GetKey(t.Context(), "kid-1"); getErr != nil || pub.N.Cmp(key1.N) != 0 {
		t.Fatalf("initial fresh GetKey failed: pub=%v err=%v", pub, getErr)
	}
	if cache.IsStaleDegraded() || cache.StaleServeCount() != 0 {
		t.Fatalf("expected non-degraded initial state, got degraded=%v count=%d", cache.IsStaleDegraded(), cache.StaleServeCount())
	}

	// Upstream starts failing with 503; advance past refreshInterval (1h) but within maxStaleAge (2h).
	failUpstream.Store(true)
	advance(75 * time.Minute)

	if pub, getErr := cache.GetKey(t.Context(), "kid-1"); getErr != nil || pub.N.Cmp(key1.N) != 0 {
		t.Fatalf("expected SWR fallback within MaxStaleAge, got pub=%v err=%v", pub, getErr)
	}
	if !cache.IsStaleDegraded() || cache.StaleServeCount() < 1 {
		t.Fatalf("expected degraded SWR telemetry, got degraded=%v count=%d", cache.IsStaleDegraded(), cache.StaleServeCount())
	}

	// Immediate second lookup within MinReloadGap uses lock-free SWR fast path.
	if pub, getErr := cache.GetKey(t.Context(), "kid-1"); getErr != nil || pub.N.Cmp(key1.N) != 0 {
		t.Fatalf("expected cooldown SWR fallback, got pub=%v err=%v", pub, getErr)
	}
	if cache.StaleServeCount() < 2 {
		t.Fatalf("expected StaleServeCount >= 2, got %d", cache.StaleServeCount())
	}

	// Advance past MaxStaleAge (2h total); GetKey MUST fail closed.
	advance(60 * time.Minute)
	if pub, getErr := cache.GetKey(t.Context(), "kid-1"); getErr == nil || pub != nil {
		t.Fatalf("expected fail-closed after MaxStaleAge expiry, got pub=%v err=%v", pub, getErr)
	}

	// Recover upstream; Refresh restores fresh state.
	failUpstream.Store(false)
	if refErr := cache.Refresh(t.Context()); refErr != nil {
		t.Fatalf("recovery Refresh failed: %v", refErr)
	}
	if cache.IsStaleDegraded() {
		t.Fatal("expected IsStaleDegraded=false after recovery Refresh")
	}
	if pub, getErr := cache.GetKey(t.Context(), "kid-1"); getErr != nil || pub.N.Cmp(key1.N) != 0 {
		t.Fatalf("expected recovered GetKey to succeed, got pub=%v err=%v", pub, getErr)
	}
}

func TestJWKSCache_NegativeKidCacheThrottledAndBounded(t *testing.T) {
	key1, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}

	var fetchCount atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fetchCount.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]any{makeJWKSEntry("kid-1", &key1.PublicKey)},
		})
	}))
	defer srv.Close()

	var clockMu sync.Mutex
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}

	cache := NewJWKSCache(
		srv.URL,
		WithHTTPClient(srv.Client()),
		WithRefreshInterval(time.Hour),
		WithMinReloadGap(30*time.Second),
		WithClock(clock),
	)
	defer func() { _ = cache.Close() }()

	// Advance past initial cooldown so first unknown kid triggers one refresh.
	clockMu.Lock()
	now = now.Add(time.Minute)
	clockMu.Unlock()

	before := fetchCount.Load()
	if _, getErr := cache.GetKey(t.Context(), "unknown-1"); getErr == nil {
		t.Fatal("expected error for unknown-1")
	}
	afterFirst := fetchCount.Load()
	if afterFirst != before+1 {
		t.Fatalf("expected 1 refresh for first unknown kid, got %d", afterFirst-before)
	}

	// Repeated unknown-1 within MinReloadGap must hit negative cache without refetching.
	if _, getErr := cache.GetKey(t.Context(), "unknown-1"); getErr == nil {
		t.Fatal("expected error for cached unknown-1")
	}
	if fetchCount.Load() != afterFirst {
		t.Fatalf("expected negative-kid cache hit without refetch, fetches=%d", fetchCount.Load())
	}

	// Flood > maxNegativeKidCacheEntries distinct unknown kids: cache remains bounded.
	for i := range maxNegativeKidCacheEntries + 64 {
		_, _ = cache.GetKey(t.Context(), fmt.Sprintf("flood-kid-%d", i))
	}
	cache.mu.RLock()
	negSize := len(cache.unknownKids)
	cache.mu.RUnlock()
	if negSize > maxNegativeKidCacheEntries {
		t.Fatalf("negative-kid cache exceeded bound: %d > %d", negSize, maxNegativeKidCacheEntries)
	}

	// Successful Refresh clears negative-kid cache.
	if refErr := cache.Refresh(t.Context()); refErr != nil {
		t.Fatalf("Refresh failed: %v", refErr)
	}
	cache.mu.RLock()
	negSize = len(cache.unknownKids)
	cache.mu.RUnlock()
	if negSize != 0 {
		t.Fatalf("expected negative-kid cache cleared after Refresh, got %d entries", negSize)
	}
}
