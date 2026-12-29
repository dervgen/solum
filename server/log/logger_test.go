package log

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/dervgen/solum/core/httpmw"
	solumtrace "github.com/dervgen/solum/core/trace"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
)

func TestNewDefaultsToJSON(t *testing.T) {
	var buf bytes.Buffer
	logger := New(WithOutput(&buf))
	logger.Info("hello")

	var m map[string]any
	if err := json.Unmarshal(buf.Bytes(), &m); err != nil {
		t.Fatalf("expected JSON output, got: %s", buf.String())
	}
	if _, ok := m["msg"]; !ok {
		t.Fatal("expected 'msg' field in JSON output")
	}
}

func TestWithText(t *testing.T) {
	var buf bytes.Buffer
	logger := New(WithText(), WithOutput(&buf))
	logger.Info("hello")

	out := buf.String()
	// Text format should not be valid JSON.
	var m map[string]any
	if err := json.Unmarshal([]byte(out), &m); err == nil {
		t.Fatal("expected non-JSON output for text format")
	}
	if !strings.Contains(out, "hello") {
		t.Fatalf("expected 'hello' in output, got: %s", out)
	}
}

func TestWithLevel(t *testing.T) {
	var buf bytes.Buffer
	logger := New(WithOutput(&buf), WithLevel(slog.LevelWarn))

	logger.Info("should-not-appear")
	if buf.Len() > 0 {
		t.Fatalf("INFO should be filtered at WARN level, got: %s", buf.String())
	}

	logger.Warn("should-appear")
	if buf.Len() == 0 {
		t.Fatal("WARN should not be filtered at WARN level")
	}
}

func TestWithOutput(t *testing.T) {
	var buf bytes.Buffer
	logger := New(WithOutput(&buf))
	logger.Info("output-test")

	if !strings.Contains(buf.String(), "output-test") {
		t.Fatalf("expected 'output-test' in output, got: %s", buf.String())
	}
}

func TestWithSource(t *testing.T) {
	var buf bytes.Buffer
	logger := New(WithOutput(&buf), WithSource())
	logger.Info("source-test")

	out := buf.String()
	// Source info should include the test file name.
	if !strings.Contains(out, "logger_test.go") {
		t.Fatalf("expected source info in output, got: %s", out)
	}
}

func TestWithTraceContext(t *testing.T) {
	var buf bytes.Buffer
	logger := New(WithOutput(&buf), WithTraceContext())

	// Create a real span using the SDK.
	tp := sdktrace.NewTracerProvider()
	defer func() { _ = tp.Shutdown(context.Background()) }()

	tracer := tp.Tracer("test")
	ctx, span := tracer.Start(context.Background(), "test-span")
	defer span.End()

	spanCtx := span.SpanContext()

	logger.InfoContext(ctx, "with-trace")

	out := buf.String()
	if !strings.Contains(out, spanCtx.TraceID().String()) {
		t.Fatalf("expected trace_id %s in output, got: %s", spanCtx.TraceID().String(), out)
	}
	if !strings.Contains(out, spanCtx.SpanID().String()) {
		t.Fatalf("expected span_id %s in output, got: %s", spanCtx.SpanID().String(), out)
	}
}

func TestWithTraceContext_NoSpan(t *testing.T) {
	var buf bytes.Buffer
	logger := New(WithOutput(&buf), WithTraceContext())
	logger.InfoContext(context.Background(), "no-span")

	out := buf.String()
	if strings.Contains(out, "trace_id") {
		t.Fatalf("expected no trace_id without active span, got: %s", out)
	}
	if strings.Contains(out, "span_id") {
		t.Fatalf("expected no span_id without active span, got: %s", out)
	}
}

func TestWithJSON_Format(t *testing.T) {
	var buf bytes.Buffer
	logger := New(WithJSON(), WithOutput(&buf))
	logger.Info("json-test", "key", "value")

	var m map[string]any
	if err := json.Unmarshal(buf.Bytes(), &m); err != nil {
		t.Fatalf("expected valid JSON: %v", err)
	}
	for _, field := range []string{"msg", "level", "time"} {
		if _, ok := m[field]; !ok {
			t.Errorf("expected %q field in JSON output", field)
		}
	}
}

func TestWithAttrs(t *testing.T) {
	var buf bytes.Buffer
	logger := New(WithOutput(&buf), WithTraceContext())

	// Access the handler directly via the logger.
	handler := logger.Handler()
	newHandler := handler.WithAttrs([]slog.Attr{slog.String("service", "test-svc")})
	attrLogger := slog.New(newHandler)

	attrLogger.Info("attr-test")

	out := buf.String()
	if !strings.Contains(out, "test-svc") {
		t.Fatalf("expected WithAttrs attribute in output, got: %s", out)
	}
}

func TestWithGroup(t *testing.T) {
	var buf bytes.Buffer
	logger := New(WithOutput(&buf))

	handler := logger.Handler()
	groupHandler := handler.WithGroup("request")
	groupLogger := slog.New(groupHandler)

	groupLogger.Info("group-test", "method", "GET")

	out := buf.String()
	// In JSON, group nests attributes: "request":{"method":"GET"}
	var m map[string]any
	if err := json.Unmarshal([]byte(out), &m); err != nil {
		t.Fatalf("expected valid JSON: %v", err)
	}
	if _, ok := m["request"]; !ok {
		t.Fatalf("expected 'request' group in JSON output, got: %s", out)
	}
}

// Ensure the handler properly satisfies the interface.
func TestTraceContextHandlerInterface(_ *testing.T) {
	var buf bytes.Buffer
	logger := New(WithOutput(&buf), WithTraceContext())
	_ = logger.Handler()
	_ = sdktrace.NewTracerProvider().Tracer("test")
}

func TestTraceContextHandler_ClonesRecordAndInjectsRequestID(t *testing.T) {
	var buf bytes.Buffer
	logger := New(WithOutput(&buf), WithTraceContext())

	tp := sdktrace.NewTracerProvider()
	defer func() { _ = tp.Shutdown(context.Background()) }()
	ctx, span := tp.Tracer("test").Start(context.Background(), "op")
	defer span.End()

	var enrichedCtx context.Context
	h := httpmw.RequestIDHTTP(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		enrichedCtx = r.Context()
	}))
	req := httptest.NewRequest(http.MethodGet, "/", http.NoBody).WithContext(ctx)
	req.Header.Set(httpmw.RequestIDHeader, "req-log-clone-1")
	h.ServeHTTP(httptest.NewRecorder(), req)

	orig := slog.NewRecord(time.Now(), slog.LevelInfo, "clone-check", 0)
	orig.AddAttrs(slog.String("k", "v"))
	beforeAttrs := orig.NumAttrs()

	if err := logger.Handler().Handle(enrichedCtx, orig); err != nil {
		t.Fatalf("Handle failed: %v", err)
	}
	if orig.NumAttrs() != beforeAttrs {
		t.Fatalf("Handle mutated caller slog.Record: NumAttrs %d -> %d", beforeAttrs, orig.NumAttrs())
	}

	out := buf.String()
	if !strings.Contains(out, `"request_id":"req-log-clone-1"`) {
		t.Fatalf("expected request_id in JSON log, got: %s", out)
	}
	if !strings.Contains(out, span.SpanContext().TraceID().String()) {
		t.Fatalf("expected trace_id in JSON log, got: %s", out)
	}
}

func TestWithTraceContext_CoreTraceFallbackAndOTelPrecedence(t *testing.T) {
	var buf bytes.Buffer
	logger := New(WithOutput(&buf), WithTraceContext())

	// 1. When no OTel span is present, core/trace supplies trace_id, span_id, and request_id.
	coreCtx := solumtrace.ContextWithTrace(context.Background(), solumtrace.Context{
		TraceID:   "0123456789abcdef0123456789abcdef",
		SpanID:    "0123456789abcdef",
		RequestID: "req_core_fallback_1",
	})
	logger.InfoContext(coreCtx, "core-trace-only")

	var rec map[string]any
	if err := json.Unmarshal(buf.Bytes(), &rec); err != nil {
		t.Fatalf("decode JSON log: %v", err)
	}
	if rec["trace_id"] != "0123456789abcdef0123456789abcdef" {
		t.Fatalf("expected core/trace trace_id, got %v", rec["trace_id"])
	}
	if rec["span_id"] != "0123456789abcdef" {
		t.Fatalf("expected core/trace span_id, got %v", rec["span_id"])
	}
	if rec["request_id"] != "req_core_fallback_1" {
		t.Fatalf("expected core/trace request_id, got %v", rec["request_id"])
	}

	// 2. When an active OTel span is present alongside core/trace, OTel takes precedence.
	buf.Reset()
	tp := sdktrace.NewTracerProvider()
	defer func() { _ = tp.Shutdown(context.Background()) }()
	otelCtx, span := tp.Tracer("test").Start(coreCtx, "otel-op")
	defer span.End()

	logger.InfoContext(otelCtx, "otel-over-core")

	rec = nil
	if err := json.Unmarshal(buf.Bytes(), &rec); err != nil {
		t.Fatalf("decode JSON log: %v", err)
	}
	if rec["trace_id"] != span.SpanContext().TraceID().String() {
		t.Fatalf("expected OTel trace_id %s, got %v", span.SpanContext().TraceID().String(), rec["trace_id"])
	}
	if rec["span_id"] != span.SpanContext().SpanID().String() {
		t.Fatalf("expected OTel span_id %s, got %v", span.SpanContext().SpanID().String(), rec["span_id"])
	}
}
