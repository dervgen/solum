package httpclient

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/sony/gobreaker/v2"
)

func TestWave0_HTTPErrorPreserves5xxBodyAndHeaders(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Retry-After", "42")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"error":"overloaded","agent_fix_hint":"retry later"}`))
	}))
	defer srv.Close()

	c := New(Config{BaseURL: srv.URL, MaxRetries: 0})
	_, err := c.Get(context.Background(), "/status")
	if err == nil {
		t.Fatal("expected error on 503")
	}
	var httpErr *HTTPError
	if !errors.As(err, &httpErr) {
		t.Fatalf("expected *HTTPError via errors.As, got %T (%v)", err, err)
	}
	if httpErr.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("StatusCode = %d, want 503", httpErr.StatusCode)
	}
	if httpErr.Header.Get("Retry-After") != "42" {
		t.Fatalf("Retry-After = %q, want 42", httpErr.Header.Get("Retry-After"))
	}
	if !strings.Contains(string(httpErr.Body), "agent_fix_hint") {
		t.Fatalf("expected preserved body, got %q", string(httpErr.Body))
	}
}

func TestWave0_CircuitBreakerIgnoresCallerContextCanceled(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(2 * time.Second):
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer srv.Close()

	c := New(Config{
		BaseURL:    srv.URL,
		MaxRetries: 0,
		CircuitBreaker: &gobreaker.Settings{
			Name: "test-cancel",
			ReadyToTrip: func(counts gobreaker.Counts) bool {
				return counts.ConsecutiveFailures >= 2
			},
		},
	})

	for range 5 {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_, err := c.Get(ctx, "/slow")
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
	}
	if state := c.cb.State(); state != gobreaker.StateClosed {
		t.Fatalf("expected breaker to remain closed after caller cancellations, got %v", state)
	}
}
