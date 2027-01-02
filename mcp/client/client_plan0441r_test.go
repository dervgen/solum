package client

import (
	"context"
	"testing"
	"time"
)

func TestDiscoverProtectedResource_BlocksMetadataAndNonLoopbackHTTP(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	// Even with allowLoopbackHTTP=true, cloud metadata HTTP must be rejected immediately.
	if _, err := DiscoverProtectedResource(ctx, nil, "http://169.254.169.254/mcp", true); err == nil {
		t.Fatal("expected metadata HTTP endpoint to be rejected")
	}

	// Non-loopback HTTPS with allowLoopbackHTTP=true must not allow loopback IP literals.
	if _, err := DiscoverProtectedResource(ctx, nil, "https://169.254.169.254/mcp", true); err == nil {
		t.Fatal("expected metadata HTTPS endpoint to be rejected")
	}
}
