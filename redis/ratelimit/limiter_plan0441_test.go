package ratelimit

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
)

func TestKeyedHTTPMiddlewareWithFailClosedReturns503OnBackendError(t *testing.T) {
	t.Parallel()

	// Unreachable closed port triggers immediate Redis dial failure.
	rdb := redis.NewClient(&redis.Options{
		Addr:        "127.0.0.1:1",
		DialTimeout: 50 * time.Millisecond,
		ReadTimeout: 50 * time.Millisecond,
		MaxRetries:  0,
	})
	defer func() { _ = rdb.Close() }()

	sw := NewSlidingWindow(rdb, time.Minute, 10)
	h := KeyedHTTPMiddlewareWithOptions(sw, nil, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}), WithFailClosed())

	req := httptest.NewRequest(http.MethodPost, "/login", http.NoBody)
	req.RemoteAddr = "127.0.0.1:12345"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 Service Unavailable in fail-closed mode, got %d", rec.Code)
	}
}
