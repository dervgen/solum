package client

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDiscoverProtectedResourceBlocksCloudMetadataSSRFWhenLoopbackAllowed(t *testing.T) {
	t.Parallel()

	// Even with allowLoopbackHTTP=true, non-loopback HTTP (like cloud metadata 169.254.169.254)
	// must be rejected before any network dial.
	if _, err := DiscoverProtectedResource(context.Background(), nil, "http://169.254.169.254/mcp", true); err == nil {
		t.Fatal("expected DiscoverProtectedResource to block http://169.254.169.254 even when allowLoopbackHTTP=true")
	}

	// Reject oversized (>1 MiB) metadata payload.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.well-known/oauth-protected-resource" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"resource":"` + strings.Repeat("a", (1<<20)+64) + `"}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	if _, err := DiscoverProtectedResource(context.Background(), nil, srv.URL+"/mcp", true); err == nil {
		t.Fatal("expected oversized metadata response to be rejected")
	}
}
