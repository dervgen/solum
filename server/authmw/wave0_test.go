package authmw_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/dervgen/solum/server/authmw"
)

// TestJWKSCache_EmptyCacheRecoversQuicklyAfterBootFailure verifies CB-P1-01:
// an initial failed warmup at boot must not poison empty cache for the full 10s minReloadGap.
func TestJWKSCache_EmptyCacheRecoversQuicklyAfterBootFailure(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	var ready atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if !ready.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]any{{
				"kty": "RSA", "use": "sig", "alg": "RS256", "kid": "boot-kid",
				"n": base64.RawURLEncoding.EncodeToString(priv.N.Bytes()),
				"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(priv.PublicKey.E)).Bytes()),
			}},
		})
	}))
	defer srv.Close()

	cache := authmw.NewJWKSCache(
		srv.URL,
		authmw.WithHTTPClient(srv.Client()),
		authmw.WithMinReloadGap(10*time.Second),
	)
	defer func() { _ = cache.Close() }()

	// Identity provider finishes booting shortly after client startup.
	ready.Store(true)
	time.Sleep(550 * time.Millisecond)

	key, err := cache.GetKey(context.Background(), "boot-kid")
	if err != nil || key == nil {
		t.Fatalf("expected empty JWKS cache to recover within <1s (not 10s), got key=%v err=%v", key, err)
	}
}

func BenchmarkAuthenticator_VerifyToken_HMAC(b *testing.B) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	tok := jwt.NewWithClaims(jwt.SigningMethodHS256, authmw.Claims{
		Subject: "user-1",
		Type:    authmw.PrincipalTypeUser,
		Role:    "operator",
		Scopes:  []string{"services.foundry"},
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    "https://passport.dervgen.com",
			Subject:   "user-1",
			Audience:  jwt.ClaimStrings{"foundary"},
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
		},
	})
	signed, err := tok.SignedString(secret)
	if err != nil {
		b.Fatalf("sign: %v", err)
	}
	auth := authmw.NewAuthenticator(authmw.Config{
		JWTSecret: secret,
		Issuer:    "https://passport.dervgen.com",
		Audience:  "foundary",
	})
	defer auth.Close()

	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if _, _, err := auth.VerifyToken(ctx, signed); err != nil {
			b.Fatalf("VerifyToken: %v", err)
		}
	}
}
