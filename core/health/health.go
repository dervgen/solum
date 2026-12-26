// Package health provides zero-dependency Kubernetes-compatible liveness and
// readiness health checks using Go's standard net/http package.
package health

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"sync"
	"time"
)

const defaultCheckTimeout = 5 * time.Second

// Status represents the health status of a component.
type Status string

const (
	// StatusUp indicates the component is healthy.
	StatusUp Status = "up"
	// StatusDown indicates the component is unhealthy.
	StatusDown Status = "down"
)

// Check is the result of a single health check.
type Check struct {
	Name     string        `json:"name"`
	Status   Status        `json:"status"`
	Message  string        `json:"message,omitempty"`
	Duration time.Duration `json:"duration"`
}

// Checker reports component health.
type Checker interface {
	Check(ctx context.Context) Check
}

// CheckerFunc adapts a plain function into a Checker.
type CheckerFunc func(ctx context.Context) Check

// Check calls f(ctx).
func (f CheckerFunc) Check(ctx context.Context) Check {
	return f(ctx)
}

// Response is the JSON payload returned by readiness probes.
type Response struct {
	Status Status  `json:"status"`
	Checks []Check `json:"checks"`
}

// Handler manages named Checkers and exposes standard net/http handlers.
type Handler struct {
	checkers     map[string]Checker
	checkTimeout time.Duration
	mu           sync.RWMutex
}

// NewHandler creates a Handler with a default 5-second per-checker timeout.
func NewHandler() *Handler {
	return &Handler{
		checkers:     make(map[string]Checker),
		checkTimeout: defaultCheckTimeout,
	}
}

// SetCheckTimeout overrides the per-checker readiness timeout.
// Non-positive values restore the default 5-second timeout.
func (h *Handler) SetCheckTimeout(timeout time.Duration) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if timeout <= 0 {
		h.checkTimeout = defaultCheckTimeout
		return
	}
	h.checkTimeout = timeout
}

// AddChecker registers a named health checker.
func (h *Handler) AddChecker(name string, c Checker) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.checkers[name] = c
}

// Evaluate runs all registered checkers concurrently and returns the aggregate
// response and HTTP status code (200 if all up, 503 otherwise).
func (h *Handler) Evaluate(ctx context.Context) (int, Response) {
	h.mu.RLock()
	timeout := h.checkTimeout
	snapshot := make(map[string]Checker, len(h.checkers))
	names := make([]string, 0, len(h.checkers))
	for k, v := range h.checkers {
		snapshot[k] = v
		names = append(names, k)
	}
	h.mu.RUnlock()

	slices.Sort(names)

	results := make([]Check, len(names))
	var wg sync.WaitGroup
	for i, name := range names {
		checker := snapshot[name]
		wg.Add(1)
		go func(idx int, checkName string, c Checker) {
			defer wg.Done()
			results[idx] = runSingleCheck(ctx, checkName, c, timeout)
		}(i, name, checker)
	}
	wg.Wait()

	overall := StatusUp
	httpCode := http.StatusOK
	for _, r := range results {
		if r.Status == StatusDown {
			overall = StatusDown
			httpCode = http.StatusServiceUnavailable
			break
		}
	}
	return httpCode, Response{
		Status: overall,
		Checks: results,
	}
}

func runSingleCheck(parent context.Context, name string, c Checker, timeout time.Duration) (res Check) {
	start := time.Now()
	defer func() {
		if r := recover(); r != nil {
			res = Check{
				Name:     name,
				Status:   StatusDown,
				Message:  fmt.Sprintf("panic: %v", r),
				Duration: time.Since(start),
			}
		}
	}()
	if c == nil {
		return Check{
			Name:     name,
			Status:   StatusDown,
			Message:  "checker is nil",
			Duration: time.Since(start),
		}
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()

	res = c.Check(ctx)
	if res.Name == "" {
		res.Name = name
	}
	if res.Duration == 0 {
		res.Duration = time.Since(start)
	}
	if ctx.Err() != nil && res.Status == StatusUp {
		res.Status = StatusDown
		res.Message = ctx.Err().Error()
	}
	return res
}

// LiveHTTP returns a standard net/http handler for GET /healthz.
func (h *Handler) LiveHTTP() http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]Status{"status": StatusUp})
	}
}

// HealthOKHTTP returns a standard net/http handler for GET /health.
func (h *Handler) HealthOKHTTP() http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	}
}

// ReadyHTTP returns a standard net/http handler for GET /ready and GET /readyz.
func (h *Handler) ReadyHTTP() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		code, resp := h.Evaluate(r.Context())
		writeJSON(w, code, resp)
	}
}

// MountHTTP registers /health, /healthz, /ready, and /readyz on mux.
func (h *Handler) MountHTTP(mux *http.ServeMux) {
	mux.HandleFunc("GET /health", h.HealthOKHTTP())
	mux.HandleFunc("GET /healthz", h.LiveHTTP())
	mux.HandleFunc("GET /ready", h.ReadyHTTP())
	mux.HandleFunc("GET /readyz", h.ReadyHTTP())
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(payload); err != nil {
		return
	}
}
