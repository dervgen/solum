// Package pprof provides an isolated, loopback-enforced net/http/pprof debug server.
package pprof

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	httppprof "net/http/pprof"
	"net/netip"
	"sync"
	"time"
)

// Config controls the dedicated pprof debug HTTP server.
type Config struct {
	Addr             string `env:"PPROF_ADDR" envDefault:"127.0.0.1:0" yaml:"addr"`
	Enabled          bool   `env:"PPROF_ENABLED" envDefault:"true" yaml:"enabled"`
	AllowNonLoopback bool   `env:"PPROF_ALLOW_NON_LOOPBACK" envDefault:"false" yaml:"allow_non_loopback"`
}

// NewMux constructs an isolated ServeMux with explicit pprof endpoints.
// Note: Go's stdlib net/http/pprof package init() registers handlers on
// http.DefaultServeMux as a side effect; callers should always serve production
// traffic on an explicit http.NewServeMux() rather than http.DefaultServeMux.
func NewMux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /debug/pprof/", httppprof.Index)
	mux.HandleFunc("GET /debug/pprof/cmdline", httppprof.Cmdline)
	mux.HandleFunc("GET /debug/pprof/profile", httppprof.Profile)
	mux.HandleFunc("GET /debug/pprof/symbol", httppprof.Symbol)
	mux.HandleFunc("GET /debug/pprof/trace", httppprof.Trace)
	return mux
}

// Start validates loopback binding, opens a listener synchronously, and
// returns a shutdown hook suitable for shutdown.Manager.
func Start(cfg Config, logger *slog.Logger) (func(context.Context) error, net.Addr, error) {
	if !cfg.Enabled {
		return func(context.Context) error { return nil }, nil, nil
	}
	if !cfg.AllowNonLoopback {
		ap, err := netip.ParseAddrPort(cfg.Addr)
		if err != nil || !ap.Addr().IsLoopback() {
			return nil, nil, fmt.Errorf("pprof: non-loopback address %q rejected (set AllowNonLoopback to override)", cfg.Addr)
		}
	}
	ln, err := net.Listen("tcp", cfg.Addr)
	if err != nil {
		return nil, nil, fmt.Errorf("pprof: listen %s: %w", cfg.Addr, err)
	}
	srv := &http.Server{
		Handler:           NewMux(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		if serveErr := srv.Serve(ln); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) && logger != nil {
			logger.Error("pprof server stopped unexpectedly", slog.Any("error", serveErr))
		}
	}()
	shutdownFn := func(ctx context.Context) error {
		err := srv.Shutdown(ctx)
		wg.Wait()
		return err
	}
	return shutdownFn, ln.Addr(), nil
}
