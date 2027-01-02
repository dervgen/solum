package otel

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	gootel "go.opentelemetry.io/otel"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

func TestInitLocalModeAndNormalizeEndpoint(t *testing.T) {
	if _, err := Init(context.Background(), Config{}); err == nil {
		t.Fatal("expected Init with empty ServiceName to fail")
	}

	ep, insecure := normalizeOTLPEndpoint("http://127.0.0.1:4317/")
	if ep != "127.0.0.1:4317" || !insecure {
		t.Fatalf("normalize http endpoint = (%q, %v), want (127.0.0.1:4317, true)", ep, insecure)
	}
	ep2, insecure2 := normalizeOTLPEndpoint("https://otel.example.com:4317")
	if ep2 != "otel.example.com:4317" || insecure2 {
		t.Fatalf("normalize https endpoint = (%q, %v), want (otel.example.com:4317, false)", ep2, insecure2)
	}

	shutdown, err := Init(context.Background(), Config{ServiceName: "solum-otel-test"})
	if err != nil {
		t.Fatalf("Init local mode: %v", err)
	}
	if err := shutdown(context.Background()); err != nil {
		t.Fatalf("shutdown local mode: %v", err)
	}
}

func TestMiddlewareHTTPResolvesTracerDynamicallyAndGuardsDoubleWriteHeader(t *testing.T) {
	// Register middleware BEFORE installing the TracerProvider.
	h := MiddlewareHTTP("dyn-svc", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusCreated)
		w.WriteHeader(http.StatusInternalServerError) // ignored by guard
	}))

	sr := tracetest.NewSpanRecorder()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(sr))
	prev := gootel.GetTracerProvider()
	gootel.SetTracerProvider(tp)
	defer func() {
		gootel.SetTracerProvider(prev)
		_ = tp.Shutdown(context.Background())
	}()

	req := httptest.NewRequest(http.MethodPost, "/items", http.NoBody)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, want 201", rec.Code)
	}
	spans := sr.Ended()
	if len(spans) != 1 {
		t.Fatalf("expected 1 recorded span from dynamically resolved tracer, got %d", len(spans))
	}
}
