package env_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dervgen/solum/testkit/env"
)

func TestReservePortsDistinct(t *testing.T) {
	t.Parallel()
	ports := env.ReservePorts(t, 4)
	if len(ports) != 4 {
		t.Fatalf("expected 4 ports, got %d", len(ports))
	}
	seen := make(map[int]struct{}, len(ports))
	for _, p := range ports {
		if p <= 0 || p > 65535 {
			t.Fatalf("invalid port %d", p)
		}
		if _, dup := seen[p]; dup {
			t.Fatalf("duplicate reserved port %d", p)
		}
		seen[p] = struct{}{}
	}
}

func TestWaitHTTPReadyRetriesUntilHealthy(t *testing.T) {
	t.Parallel()
	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if attempts.Add(1) < 3 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := env.WaitHTTPReady(ctx, srv.URL); err != nil {
		t.Fatalf("WaitHTTPReady failed: %v", err)
	}
	if attempts.Load() < 3 {
		t.Fatalf("expected >= 3 attempts, got %d", attempts.Load())
	}
}

func TestWaitTCPReady(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := env.WaitTCPReady(ctx, srv.Listener.Addr().String()); err != nil {
		t.Fatalf("WaitTCPReady failed: %v", err)
	}
}
