package otel

import (
	"net/http"
	"net/http/httptest"
	"testing"

	gootel "go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/codes"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

func TestMiddlewareHTTP_NormalizesUnmatchedRouteAndRecordsPanic(t *testing.T) {
	exp := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exp))
	prev := gootel.GetTracerProvider()
	gootel.SetTracerProvider(tp)
	defer func() {
		gootel.SetTracerProvider(prev)
		_ = tp.Shutdown(t.Context())
	}()

	h := MiddlewareHTTP("test-svc", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/boom" {
			panic("boom")
		}
		w.WriteHeader(http.StatusOK)
	}))

	// 1. Unmatched route (r.Pattern == "") must use "_unmatched" span name (no unbounded cardinality).
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/users/12345/secret-slug", http.NoBody))
	spans := exp.GetSpans()
	if len(spans) != 1 {
		t.Fatalf("expected 1 span, got %d", len(spans))
	}
	if spans[0].Name != "GET _unmatched" {
		t.Fatalf("expected span name 'GET _unmatched', got %q", spans[0].Name)
	}

	// 2. Panic inside handler must record codes.Error before re-panicking.
	exp.Reset()
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("expected panic to propagate")
			}
		}()
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/boom", http.NoBody))
	}()
	panicSpans := exp.GetSpans()
	if len(panicSpans) != 1 {
		t.Fatalf("expected 1 panic span, got %d", len(panicSpans))
	}
	if panicSpans[0].Status.Code != codes.Error {
		t.Fatalf("expected codes.Error on panic, got %v", panicSpans[0].Status.Code)
	}
}
