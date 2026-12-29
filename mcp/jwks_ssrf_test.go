package mcp

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/dervgen/solum/core/netguard"
)

func TestJWKSKeyProvider_NEG36907_BlocksCloudMetadataSSRF(t *testing.T) {
	ctx := context.Background()

	// Default HTTPClient must block direct cloud metadata SSRF via netguard.ErrBlocked.
	p := NewJWKSKeyProvider(JWKSProviderConfig{
		JWKSURL:            "http://169.254.169.254/latest/meta-data/jwks.json",
		MinRefreshCooldown: -1,
	})
	defer p.CloseIdleConnections()

	if err := p.Refresh(ctx); !errors.Is(err, netguard.ErrBlocked) {
		t.Fatalf("expected Refresh to block metadata IP with netguard.ErrBlocked, got %v", err)
	}

	// Default HTTPClient must not follow redirects to cloud metadata endpoints.
	redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
	}))
	defer redirSrv.Close()

	pRedir := NewJWKSKeyProvider(JWKSProviderConfig{
		JWKSURL:            redirSrv.URL + "/.well-known/jwks.json",
		MinRefreshCooldown: -1,
	})
	defer pRedir.CloseIdleConnections()

	if err := pRedir.Refresh(ctx); err == nil {
		t.Fatal("expected Refresh to reject redirect response instead of following redirect to metadata")
	}
}
