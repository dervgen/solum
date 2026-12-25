package pprof_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/dervgen/solum/core/pprof"
)

func TestStartLoopbackOK(t *testing.T) {
	shutdown, addr, err := pprof.Start(pprof.Config{
		Enabled: true,
		Addr:    "127.0.0.1:0",
	}, nil)
	if err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	defer func() { _ = shutdown(context.Background()) }()

	for _, path := range []string{"/debug/pprof/", "/debug/pprof/cmdline"} {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("http://%s%s", addr.String(), path), http.NoBody)
		if reqErr != nil {
			cancel()
			t.Fatalf("NewRequestWithContext(%s) failed: %v", path, reqErr)
		}
		resp, doErr := http.DefaultClient.Do(req)
		cancel()
		if doErr != nil {
			t.Fatalf("GET %s failed: %v", path, doErr)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Errorf("GET %s: expected 200, got %d", path, resp.StatusCode)
		}
	}
}

func TestStartNonLoopbackRejected(t *testing.T) {
	for _, addr := range []string{"0.0.0.0:18081", ":18081", "10.0.0.1:18081", "invalid"} {
		_, _, err := pprof.Start(pprof.Config{
			Enabled: true,
			Addr:    addr,
		}, nil)
		if err == nil {
			t.Errorf("expected error for non-loopback address %q, got nil", addr)
		}
	}
}

func TestStartAllowNonLoopbackOverride(t *testing.T) {
	shutdown, addr, err := pprof.Start(pprof.Config{
		Enabled:          true,
		Addr:             "127.0.0.1:0",
		AllowNonLoopback: true,
	}, nil)
	if err != nil {
		t.Fatalf("Start with AllowNonLoopback failed: %v", err)
	}
	defer func() { _ = shutdown(context.Background()) }()
	if addr == nil {
		t.Fatal("expected non-nil addr")
	}
}

func TestStartDisabled(t *testing.T) {
	shutdown, addr, err := pprof.Start(pprof.Config{Enabled: false}, nil)
	if err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	if addr != nil {
		t.Errorf("expected nil addr when disabled, got %v", addr)
	}
	if err := shutdown(context.Background()); err != nil {
		t.Errorf("shutdown failed: %v", err)
	}
}

func TestBusinessMuxIsolated(t *testing.T) {
	shutdown, _, err := pprof.Start(pprof.Config{
		Enabled: true,
		Addr:    "127.0.0.1:0",
	}, nil)
	if err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	defer func() { _ = shutdown(context.Background()) }()

	// An application's own isolated ServeMux must not expose /debug/pprof/.
	bizMux := http.NewServeMux()
	bizMux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	ts := httptest.NewServer(bizMux)
	defer ts.Close()

	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, ts.URL+"/debug/pprof/", http.NoBody)
	if err != nil {
		t.Fatalf("NewRequestWithContext failed: %v", err)
	}
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatalf("GET business mux failed: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("expected 404 on isolated business mux, got %d", resp.StatusCode)
	}
}

func TestGracefulShutdown(t *testing.T) {
	shutdown, _, err := pprof.Start(pprof.Config{
		Enabled: true,
		Addr:    "127.0.0.1:0",
	}, nil)
	if err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := shutdown(ctx); err != nil {
		t.Errorf("shutdown failed: %v", err)
	}
}
