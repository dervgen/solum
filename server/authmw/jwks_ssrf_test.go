package authmw

import (
	"crypto/rsa"
	"errors"
	"math/big"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dervgen/solum/core/netguard"
)

func TestJWKSCache_DefaultClientBlocksMetadataSSRF(t *testing.T) {
	cache := NewJWKSCache(
		"http://169.254.169.254/latest/meta-data/",
		WithRefreshInterval(time.Hour),
		WithMinReloadGap(0),
	)
	defer func() { _ = cache.Close() }()

	err := cache.Refresh(t.Context())
	if err == nil {
		t.Fatal("expected metadata SSRF target to be blocked by default netguard client")
	}
	if !errors.Is(err, netguard.ErrBlocked) {
		t.Fatalf("expected netguard.ErrBlocked, got: %v", err)
	}
}

func TestJWKSCache_RejectsEvenRSAExponent(t *testing.T) {
	// 2048-bit modulus with invalid even public exponent e=65536.
	nBuf := make([]byte, 256)
	nBuf[0] = 0x80
	nBuf[255] = 0x01
	var kid atomic.Value
	kid.Store("even-exp")
	srv := startJWKSServer(t, &kid, map[string]*rsa.PublicKey{
		"even-exp": {
			N: new(big.Int).SetBytes(nBuf),
			E: 65536,
		},
	})
	defer srv.Close()

	cache := NewJWKSCache(srv.URL, WithRefreshInterval(time.Hour), WithMinReloadGap(0))
	defer func() { _ = cache.Close() }()

	if err := cache.Refresh(t.Context()); err == nil {
		t.Fatal("expected JWKS refresh to reject even RSA public exponent")
	}
}
