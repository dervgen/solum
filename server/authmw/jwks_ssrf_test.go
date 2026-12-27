package authmw

import (
	"errors"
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
