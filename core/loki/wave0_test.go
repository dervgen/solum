package loki

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestWave0_FlushRequeuesOnTransient5xx(t *testing.T) {
	var failFirst atomic.Bool
	failFirst.Store(true)
	var received []string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if failFirst.Swap(false) {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("temporary outage"))
			return
		}
		body, _ := io.ReadAll(r.Body)
		var req pushRequest
		if err := json.Unmarshal(body, &req); err == nil {
			for _, st := range req.Streams {
				for _, v := range st.Values {
					if len(v) == 2 {
						received = append(received, v[1])
					}
				}
			}
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	c, err := New(Config{
		Endpoint:      srv.URL,
		BatchSize:     1000,
		FlushInterval: time.Hour,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })

	ctx := context.Background()
	if err := c.Push(ctx, map[string]string{"app": "test"}, "log-before-outage"); err != nil {
		t.Fatalf("Push: %v", err)
	}
	if err := c.Flush(ctx); err == nil {
		t.Fatal("expected first Flush to fail with 503")
	}
	if err := c.Push(ctx, map[string]string{"app": "test"}, "log-after-outage"); err != nil {
		t.Fatalf("Push 2: %v", err)
	}
	if err := c.Flush(ctx); err != nil {
		t.Fatalf("second Flush failed: %v", err)
	}
	if len(received) != 2 || received[0] != "log-before-outage" || received[1] != "log-after-outage" {
		t.Fatalf("expected chronological recovery of both logs, got %v", received)
	}
}
