// Package httpserver provides hardened net/http server construction,
// middleware chaining, and context-driven graceful shutdown lifecycle helpers.
package httpserver

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultAddr is the default loopback listen address when Config.Addr is empty.
	DefaultAddr = "127.0.0.1:0"
	// DefaultReadHeaderTimeout is the default maximum duration for reading request headers.
	DefaultReadHeaderTimeout = 10 * time.Second
	// DefaultReadTimeout is the default maximum duration for reading an entire request.
	DefaultReadTimeout = 30 * time.Second
	// DefaultWriteTimeout is the default maximum duration before timing out response writes.
	DefaultWriteTimeout = 60 * time.Second
	// DefaultIdleTimeout is the default maximum duration to wait for the next keep-alive request.
	DefaultIdleTimeout = 120 * time.Second
	// DefaultShutdownTimeout is the default grace period for draining active connections on shutdown.
	DefaultShutdownTimeout = 15 * time.Second
	// DefaultMaxHeaderBytes is the default maximum size of request headers (1 MiB).
	DefaultMaxHeaderBytes = 1 << 20
)

// Config configures a hardened net/http server.
type Config struct {
	Addr              string
	ReadHeaderTimeout time.Duration
	ReadTimeout       time.Duration
	WriteTimeout      time.Duration
	IdleTimeout       time.Duration
	ShutdownTimeout   time.Duration
	MaxHeaderBytes    int
	DefaultLoopback   bool
}

// WithDefaults returns a copy of c with zero or negative fields populated
// using safe production defaults.
func (c Config) WithDefaults() Config {
	addr := strings.TrimSpace(c.Addr)
	switch {
	case addr == "":
		addr = DefaultAddr
	case c.DefaultLoopback && strings.HasPrefix(addr, ":"):
		addr = "127.0.0.1" + addr
	}
	c.Addr = addr

	if c.ReadHeaderTimeout <= 0 {
		c.ReadHeaderTimeout = DefaultReadHeaderTimeout
	}
	if c.ReadTimeout <= 0 {
		c.ReadTimeout = DefaultReadTimeout
	}
	if c.WriteTimeout <= 0 {
		c.WriteTimeout = DefaultWriteTimeout
	}
	if c.IdleTimeout <= 0 {
		c.IdleTimeout = DefaultIdleTimeout
	}
	if c.ShutdownTimeout <= 0 {
		c.ShutdownTimeout = DefaultShutdownTimeout
	}
	if c.MaxHeaderBytes <= 0 {
		c.MaxHeaderBytes = DefaultMaxHeaderBytes
	}
	return c
}

// New constructs an *http.Server with hardened timeout and header-limit defaults.
func New(handler http.Handler, cfg Config) *http.Server {
	resolved := cfg.WithDefaults()
	return &http.Server{
		Addr:              resolved.Addr,
		Handler:           handler,
		ReadHeaderTimeout: resolved.ReadHeaderTimeout,
		ReadTimeout:       resolved.ReadTimeout,
		WriteTimeout:      resolved.WriteTimeout,
		IdleTimeout:       resolved.IdleTimeout,
		MaxHeaderBytes:    resolved.MaxHeaderBytes,
	}
}

// Run binds a TCP listener on srv.Addr, serves requests until ctx is canceled
// or srv fails, and gracefully drains active connections using shutdownTimeout
// (defaulting to DefaultShutdownTimeout when <= 0). It returns nil when the
// server shuts down cleanly via http.ErrServerClosed.
func Run(ctx context.Context, srv *http.Server, shutdownTimeout time.Duration) error {
	if srv == nil {
		return errors.New("httpserver: nil server")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if shutdownTimeout <= 0 {
		shutdownTimeout = DefaultShutdownTimeout
	}

	addr := strings.TrimSpace(srv.Addr)
	if addr == "" {
		addr = DefaultAddr
	}

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("httpserver: listen %s: %w", addr, err)
	}

	var wg sync.WaitGroup
	serveErrCh := make(chan error, 1)
	wg.Add(1)
	go func() {
		defer wg.Done()
		serveErrCh <- srv.Serve(ln)
	}()
	defer wg.Wait()

	select {
	case serveErr := <-serveErrCh:
		if serveErr == nil || errors.Is(serveErr, http.ErrServerClosed) {
			return nil
		}
		return fmt.Errorf("httpserver: serve: %w", serveErr)
	case <-ctx.Done():
		drainCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), shutdownTimeout)
		defer cancel()

		shutdownErr := srv.Shutdown(drainCtx)
		if shutdownErr != nil {
			if closeErr := srv.Close(); closeErr != nil {
				shutdownErr = errors.Join(shutdownErr, closeErr)
			}
		}

		serveErr := <-serveErrCh
		if shutdownErr != nil {
			return fmt.Errorf("httpserver: shutdown: %w", shutdownErr)
		}
		if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			return fmt.Errorf("httpserver: serve: %w", serveErr)
		}
		return nil
	}
}

// Chain wraps h with middlewares mws so that mws[0] is applied outermost
// (executed first on incoming requests). Nil middleware functions are skipped.
func Chain(h http.Handler, mws ...func(http.Handler) http.Handler) http.Handler {
	wrapped := h
	for i := len(mws) - 1; i >= 0; i-- {
		if mws[i] == nil {
			continue
		}
		wrapped = mws[i](wrapped)
	}
	return wrapped
}
