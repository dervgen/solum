package deviceauth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestPoll_RespectsDeadlineAndClampsSleep(t *testing.T) {
	t.Parallel()

	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if attempts.Add(1) == 1 {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "authorization_pending"})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "tok-ok",
			"token_type":   "Bearer",
			"expires_in":   3600,
		})
	}))
	defer srv.Close()

	client, err := NewOAuthClient(OAuthConfig{
		IssuerURL:  srv.URL,
		ClientID:   "test-cli",
		HTTPClient: srv.Client(),
	})
	if err != nil {
		t.Fatalf("NewOAuthClient: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	tok, err := client.Poll(ctx, &DeviceAuthorization{
		DeviceCode: "dev-code",
		Interval:   1,
		ExpiresIn:  3,
	})
	if err != nil {
		t.Fatalf("Poll unexpectedly failed: %v", err)
	}
	if tok.AccessToken != "tok-ok" {
		t.Fatalf("expected tok-ok, got %q", tok.AccessToken)
	}

	// Verify context cancellation while waiting on a clamped remaining window returns ctx error
	// instead of falsely returning ErrOAuthExpiredToken immediately at t=0.
	pendingSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "authorization_pending"})
	}))
	defer pendingSrv.Close()

	c2, err := NewOAuthClient(OAuthConfig{
		IssuerURL:  pendingSrv.URL,
		ClientID:   "test-cli",
		HTTPClient: pendingSrv.Client(),
	})
	if err != nil {
		t.Fatalf("NewOAuthClient c2: %v", err)
	}
	cctx, ccancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer ccancel()
	_, err = c2.Poll(cctx, &DeviceAuthorization{
		DeviceCode: "dev-code",
		Interval:   5,
		ExpiresIn:  2,
	})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded (not premature ErrOAuthExpiredToken), got %v", err)
	}
}
