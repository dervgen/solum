package loki

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func newTestClient(t *testing.T, handler http.Handler) *Client {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)

	c, err := New(Config{
		Endpoint:      srv.URL,
		BatchSize:     1000,
		FlushInterval: time.Hour,
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func TestSlogHandlerEnabled(t *testing.T) {
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))

	handler := NewSlogHandler(c, map[string]string{"app": "test"}, slog.HandlerOptions{
		Level: slog.LevelWarn,
	})

	if handler.Enabled(context.Background(), slog.LevelInfo) {
		t.Fatal("expected INFO to be disabled at WARN level")
	}
	if !handler.Enabled(context.Background(), slog.LevelWarn) {
		t.Fatal("expected WARN to be enabled at WARN level")
	}
	if !handler.Enabled(context.Background(), slog.LevelError) {
		t.Fatal("expected ERROR to be enabled at WARN level")
	}
}

func TestSlogHandlerHandle(t *testing.T) {
	var receivedBody string

	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		receivedBody = string(body)
		w.WriteHeader(http.StatusNoContent)
	}))

	handler := NewSlogHandler(c, map[string]string{"app": "test"})
	logger := slog.New(handler)
	logger.Info("test message", "key", "value")

	// Flush to send to server.
	if err := c.Flush(context.Background()); err != nil {
		t.Fatalf("Flush failed: %v", err)
	}

	if receivedBody == "" {
		t.Fatal("expected server to receive data")
	}

	var req pushRequest
	if err := json.Unmarshal([]byte(receivedBody), &req); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if len(req.Streams) == 0 {
		t.Fatal("expected at least one stream")
	}
	if len(req.Streams[0].Values) == 0 {
		t.Fatal("expected at least one value")
	}
	line := req.Streams[0].Values[0][1]
	if !strings.Contains(line, "test message") {
		t.Fatalf("expected 'test message' in line, got: %s", line)
	}
	if !strings.Contains(line, "key=value") {
		t.Fatalf("expected 'key=value' in line, got: %s", line)
	}
}

func TestSlogHandlerWithAttrs(t *testing.T) {
	var receivedBody string

	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		receivedBody = string(body)
		w.WriteHeader(http.StatusNoContent)
	}))

	handler := NewSlogHandler(c, map[string]string{"app": "test"})
	handler = handler.WithAttrs([]slog.Attr{slog.String("service", "mysvc")})
	logger := slog.New(handler)
	logger.Info("attrs test")

	if err := c.Flush(context.Background()); err != nil {
		t.Fatalf("Flush failed: %v", err)
	}

	var req pushRequest
	_ = json.Unmarshal([]byte(receivedBody), &req)
	if len(req.Streams) == 0 || len(req.Streams[0].Values) == 0 {
		t.Fatal("expected data in push request")
	}
	line := req.Streams[0].Values[0][1]
	if !strings.Contains(line, "service=mysvc") {
		t.Fatalf("expected 'service=mysvc' in line, got: %s", line)
	}
}

func TestSlogHandlerWithGroup(t *testing.T) {
	var receivedBody string

	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		receivedBody = string(body)
		w.WriteHeader(http.StatusNoContent)
	}))

	handler := NewSlogHandler(c, map[string]string{"app": "test"})
	handler = handler.WithGroup("request")
	logger := slog.New(handler)
	logger.Info("group test", "method", "GET")

	if err := c.Flush(context.Background()); err != nil {
		t.Fatalf("Flush failed: %v", err)
	}

	var req pushRequest
	_ = json.Unmarshal([]byte(receivedBody), &req)
	if len(req.Streams) == 0 || len(req.Streams[0].Values) == 0 {
		t.Fatal("expected data in push request")
	}
	line := req.Streams[0].Values[0][1]
	if !strings.Contains(line, "request.method=GET") {
		t.Fatalf("expected 'request.method=GET' in line, got: %s", line)
	}
}

func TestSlogHandlerLevelLabel(t *testing.T) {
	var received pushRequest

	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &received)
		w.WriteHeader(http.StatusNoContent)
	}))

	handler := NewSlogHandler(c, map[string]string{"app": "test"})
	logger := slog.New(handler)
	logger.Warn("warn message")

	if err := c.Flush(context.Background()); err != nil {
		t.Fatalf("Flush failed: %v", err)
	}

	if len(received.Streams) == 0 {
		t.Fatal("expected at least one stream")
	}
	if received.Streams[0].Stream["level"] != "WARN" {
		t.Fatalf("expected level label 'WARN', got %q", received.Streams[0].Stream["level"])
	}
}

func TestNewSlogHandlerNilClient(t *testing.T) {
	h := NewSlogHandler(nil, map[string]string{"app": "test"})
	if h != slog.DiscardHandler {
		t.Fatalf("expected slog.DiscardHandler for nil client, got %T", h)
	}
	if h.Enabled(context.Background(), slog.LevelError) {
		t.Fatal("expected DiscardHandler to report Enabled=false")
	}
	// Logging through the returned handler must be a safe no-op without panicking.
	slog.New(h).Error("discarded message", "k", "v")
}
