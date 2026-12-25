//go:build e2e

package httpclient

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/propagation"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

func TestE2E_HttpClient_RealServer(t *testing.T) {
	var attempts atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := attempts.Add(1)

		switch r.URL.Path {
		case "/ok":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{"status": "ok"})

		case "/echo":
			body, _ := io.ReadAll(r.Body)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(body)

		case "/retry":
			if n <= 2 {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("success"))

		case "/headers":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{
				"x-custom":  r.Header.Get("X-Custom"),
				"x-default": r.Header.Get("X-Default"),
			})

		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	c := New(Config{
		BaseURL:      srv.URL,
		MaxRetries:   3,
		RetryWaitMin: time.Millisecond,
		RetryWaitMax: 10 * time.Millisecond,
		Headers:      map[string]string{"X-Default": "default-val"},
	})

	// GET /ok
	resp, err := c.Get(context.Background(), "/ok")
	if err != nil {
		t.Fatalf("GET /ok: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}

	// POST /echo with JSON body
	type payload struct {
		Name string `json:"name"`
	}
	resp2, err := c.Post(context.Background(), "/echo", WithJSON(payload{Name: "test"}))
	if err != nil {
		t.Fatalf("POST /echo: %v", err)
	}
	defer resp2.Body.Close()
	var p payload
	_ = json.NewDecoder(resp2.Body).Decode(&p)
	if p.Name != "test" {
		t.Fatalf("expected name 'test', got %q", p.Name)
	}

	// GET /retry — verify retry behavior
	attempts.Store(0)
	resp3, err := c.Get(context.Background(), "/retry")
	if err != nil {
		t.Fatalf("GET /retry: %v", err)
	}
	defer resp3.Body.Close()
	if resp3.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 after retries, got %d", resp3.StatusCode)
	}
	if attempts.Load() != 3 {
		t.Fatalf("expected 3 attempts, got %d", attempts.Load())
	}

	// GET /headers — verify custom + default headers
	resp4, err := c.Get(context.Background(), "/headers", WithHeader("X-Custom", "custom-val"))
	if err != nil {
		t.Fatalf("GET /headers: %v", err)
	}
	defer resp4.Body.Close()
	var headers map[string]string
	_ = json.NewDecoder(resp4.Body).Decode(&headers)
	if headers["x-custom"] != "custom-val" {
		t.Fatalf("expected x-custom 'custom-val', got %q", headers["x-custom"])
	}
	if headers["x-default"] != "default-val" {
		t.Fatalf("expected x-default 'default-val', got %q", headers["x-default"])
	}
}

func TestE2E_HttpClient_OTelPropagation(t *testing.T) {
	// Set up in-memory span exporter.
	exporter := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(
		sdktrace.WithSyncer(exporter),
	)
	defer func() { _ = tp.Shutdown(context.Background()) }()

	otel.SetTracerProvider(tp)
	otel.SetTextMapPropagator(propagation.TraceContext{})

	var receivedTraceparent string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedTraceparent = r.Header.Get("Traceparent")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	c := New(Config{BaseURL: srv.URL, MaxRetries: 0})

	// Create a span and make a request within it.
	ctx, span := tp.Tracer("e2e-test").Start(context.Background(), "test-span")
	defer span.End()

	resp, err := c.Get(ctx, "/trace")
	if err != nil {
		t.Fatalf("GET /trace: %v", err)
	}
	defer resp.Body.Close()

	if receivedTraceparent == "" {
		t.Fatal("expected Traceparent header to be propagated")
	}
	if !strings.HasPrefix(receivedTraceparent, "00-") {
		t.Fatalf("unexpected Traceparent format: %q", receivedTraceparent)
	}
	t.Logf("Traceparent: %s", receivedTraceparent)
}
