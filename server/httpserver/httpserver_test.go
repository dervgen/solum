package httpserver

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	"go.uber.org/goleak"
)

func TestMain(m *testing.M) {
	goleak.VerifyTestMain(m)
}

func TestNewDefaults(t *testing.T) {
	baseHandler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})

	cfg := Config{}.WithDefaults()
	if cfg.ShutdownTimeout != DefaultShutdownTimeout {
		t.Fatalf("ShutdownTimeout = %v, want %v", cfg.ShutdownTimeout, DefaultShutdownTimeout)
	}

	srv := New(baseHandler, Config{})
	if srv.Addr != DefaultAddr {
		t.Fatalf("Addr = %q, want %q", srv.Addr, DefaultAddr)
	}
	if srv.ReadHeaderTimeout != DefaultReadHeaderTimeout {
		t.Fatalf("ReadHeaderTimeout = %v, want %v", srv.ReadHeaderTimeout, DefaultReadHeaderTimeout)
	}
	if srv.ReadTimeout != DefaultReadTimeout {
		t.Fatalf("ReadTimeout = %v, want %v", srv.ReadTimeout, DefaultReadTimeout)
	}
	if srv.WriteTimeout != DefaultWriteTimeout {
		t.Fatalf("WriteTimeout = %v, want %v", srv.WriteTimeout, DefaultWriteTimeout)
	}
	if srv.IdleTimeout != DefaultIdleTimeout {
		t.Fatalf("IdleTimeout = %v, want %v", srv.IdleTimeout, DefaultIdleTimeout)
	}
	if srv.MaxHeaderBytes != DefaultMaxHeaderBytes {
		t.Fatalf("MaxHeaderBytes = %d, want %d", srv.MaxHeaderBytes, DefaultMaxHeaderBytes)
	}
	if srv.Handler == nil {
		t.Fatal("Handler = nil, want non-nil")
	}
}

func TestNewCustomAndLoopback(t *testing.T) {
	cases := []struct {
		name     string
		wantAddr string
		cfg      Config
	}{
		{
			name:     "empty_addr_defaults_to_loopback_ephemeral",
			cfg:      Config{},
			wantAddr: "127.0.0.1:0",
		},
		{
			name:     "default_loopback_prefixes_port_only_addr",
			cfg:      Config{Addr: ":8080", DefaultLoopback: true},
			wantAddr: "127.0.0.1:8080",
		},
		{
			name:     "without_default_loopback_preserves_port_only_addr",
			cfg:      Config{Addr: ":8080", DefaultLoopback: false},
			wantAddr: ":8080",
		},
		{
			name:     "default_loopback_preserves_explicit_host",
			cfg:      Config{Addr: "0.0.0.0:8080", DefaultLoopback: true},
			wantAddr: "0.0.0.0:8080",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := New(nil, tc.cfg)
			if srv.Addr != tc.wantAddr {
				t.Fatalf("Addr = %q, want %q", srv.Addr, tc.wantAddr)
			}
		})
	}

	custom := New(nil, Config{
		Addr:              "127.0.0.1:9090",
		ReadHeaderTimeout: 2 * time.Second,
		ReadTimeout:       4 * time.Second,
		WriteTimeout:      6 * time.Second,
		IdleTimeout:       8 * time.Second,
		MaxHeaderBytes:    4096,
	})
	if custom.ReadHeaderTimeout != 2*time.Second ||
		custom.ReadTimeout != 4*time.Second ||
		custom.WriteTimeout != 6*time.Second ||
		custom.IdleTimeout != 8*time.Second ||
		custom.MaxHeaderBytes != 4096 {
		t.Fatalf("custom server fields not preserved: %+v", custom)
	}
}

func TestChainOrder(t *testing.T) {
	var events []string
	record := func(label string) func(http.Handler) http.Handler {
		return func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				events = append(events, label+":before")
				next.ServeHTTP(w, r)
				events = append(events, label+":after")
			})
		}
	}

	base := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		events = append(events, "handler")
		w.WriteHeader(http.StatusOK)
	})

	wrapped := Chain(base, record("mw1"), nil, record("mw2"), record("mw3"))
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/test", http.NoBody)
	wrapped.ServeHTTP(rec, req)

	want := []string{
		"mw1:before",
		"mw2:before",
		"mw3:before",
		"handler",
		"mw3:after",
		"mw2:after",
		"mw1:after",
	}
	if !reflect.DeepEqual(events, want) {
		t.Fatalf("middleware execution order = %v, want %v", events, want)
	}

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
	}
}

func TestRunGracefulDrainOnCancel(t *testing.T) {
	inFlight := make(chan struct{})
	release := make(chan struct{})

	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		close(inFlight)
		<-release
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("drained"))
	})

	addrCh := make(chan string, 1)
	srv := New(handler, Config{Addr: "127.0.0.1:0"})
	srv.BaseContext = func(ln net.Listener) context.Context {
		addrCh <- ln.Addr().String()
		return context.Background()
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	runErrCh := make(chan error, 1)
	go func() {
		runErrCh <- Run(ctx, srv, 5*time.Second)
	}()

	var boundAddr string
	select {
	case boundAddr = <-addrCh:
	case err := <-runErrCh:
		t.Fatalf("Run exited unexpectedly before binding: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for server listener")
	}

	tr := &http.Transport{DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	client := &http.Client{
		Timeout:   5 * time.Second,
		Transport: tr,
	}

	type clientResult struct {
		err  error
		body string
		code int
	}
	respCh := make(chan clientResult, 1)
	go func() {
		req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://"+boundAddr+"/drain", http.NoBody)
		if err != nil {
			respCh <- clientResult{err: err}
			return
		}
		resp, err := client.Do(req)
		if err != nil {
			respCh <- clientResult{err: err}
			return
		}
		defer func() { _ = resp.Body.Close() }()
		body, readErr := io.ReadAll(resp.Body)
		respCh <- clientResult{err: readErr, body: string(body), code: resp.StatusCode}
	}()

	select {
	case <-inFlight:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for request to reach handler")
	}

	// Trigger graceful shutdown while the request is still in flight.
	cancel()

	// Confirm shutdown waits for the in-flight request rather than exiting immediately.
	select {
	case err := <-runErrCh:
		t.Fatalf("Run returned before in-flight request drained: %v", err)
	case <-time.After(50 * time.Millisecond):
	}

	close(release)

	res := <-respCh
	if res.err != nil {
		t.Fatalf("in-flight HTTP request failed during graceful drain: %v", res.err)
	}
	if res.code != http.StatusOK || res.body != "drained" {
		t.Fatalf("response = (%d, %q), want (200, %q)", res.code, res.body, "drained")
	}

	select {
	case err := <-runErrCh:
		if err != nil {
			t.Fatalf("Run returned error on graceful shutdown: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for Run to finish")
	}
}

func TestRunEdgeCases(t *testing.T) {
	if err := Run(context.Background(), nil, time.Second); err == nil {
		t.Fatal("Run(nil server) = nil, want error")
	}

	badSrv := New(nil, Config{Addr: "127.0.0.1:999999"})
	if err := Run(context.Background(), badSrv, time.Second); err == nil {
		t.Fatal("Run(invalid addr) = nil, want error")
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	srv := New(http.NotFoundHandler(), Config{Addr: "127.0.0.1:0"})
	if err := Run(ctx, srv, 0); err != nil {
		t.Fatalf("Run with pre-canceled ctx returned error: %v", err)
	}
}
