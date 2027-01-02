package grpcutil

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"go.opentelemetry.io/otel"
	otelcodes "go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/propagation"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

type fakeServerStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (f *fakeServerStream) Context() context.Context {
	return f.ctx
}

func setupTestOTel(t *testing.T) *tracetest.SpanRecorder {
	t.Helper()
	prevTP := otel.GetTracerProvider()
	prevProp := otel.GetTextMapPropagator()
	sr := tracetest.NewSpanRecorder()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(sr))
	otel.SetTracerProvider(tp)
	otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator(
		propagation.TraceContext{},
		propagation.Baggage{},
	))
	t.Cleanup(func() {
		_ = tp.Shutdown(context.Background())
		otel.SetTracerProvider(prevTP)
		otel.SetTextMapPropagator(prevProp)
	})
	return sr
}

func scrapeMetrics(t *testing.T) string {
	t.Helper()
	w := httptest.NewRecorder()
	promhttp.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/metrics", http.NoBody))
	if w.Code != http.StatusOK {
		t.Fatalf("scrape /metrics returned %d", w.Code)
	}
	return w.Body.String()
}

func TestObservabilityUnaryInterceptor_TraceMetricsAndPanic(t *testing.T) {
	sr := setupTestOTel(t)

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	const svc = "asset-vault-unary-test"
	const method = "/dervgen.vault.v1.VaultService/GetAsset"
	interceptor := ObservabilityUnaryInterceptor(svc, logger)

	const wantTraceID = "4bf92f3577b34da6a3ce929d0e0e4736"
	md := metadata.Pairs("traceparent", "00-"+wantTraceID+"-00f067aa0ba902b7-01")
	inCtx := metadata.NewIncomingContext(context.Background(), md)

	// 1. Successful unary call inherits W3C traceparent and increments Prometheus counter.
	resp, err := interceptor(inCtx, "req", &grpc.UnaryServerInfo{FullMethod: method}, func(ctx context.Context, _ any) (any, error) {
		if ctx == nil {
			t.Fatal("expected non-nil context")
		}
		return "ok-resp", nil
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp != "ok-resp" {
		t.Fatalf("resp = %v, want ok-resp", resp)
	}

	metricsOut := scrapeMetrics(t)
	wantOKMetric := `grpc_server_handled_total{code="OK",method="` + method + `",service="` + svc + `"} 1`
	if !strings.Contains(metricsOut, wantOKMetric) {
		t.Fatalf("expected metric %q in /metrics output", wantOKMetric)
	}
	wantHistMetric := `grpc_server_handling_seconds_count{method="` + method + `",service="` + svc + `"} 1`
	if !strings.Contains(metricsOut, wantHistMetric) {
		t.Fatalf("expected histogram metric %q in /metrics output", wantHistMetric)
	}

	spans := sr.Ended()
	if len(spans) != 1 {
		t.Fatalf("expected 1 span, got %d", len(spans))
	}
	if got := spans[0].SpanContext().TraceID().String(); got != wantTraceID {
		t.Fatalf("span traceID = %s, want %s", got, wantTraceID)
	}
	if spans[0].Name() != "grpc."+method {
		t.Fatalf("span name = %q, want %q", spans[0].Name(), "grpc."+method)
	}

	// 2. Client-side gRPC error (NotFound) preserves status code and keeps span status Unset
	// per OpenTelemetry gRPC server semantic conventions (only server-side failures set Error).
	_, err = interceptor(inCtx, "req", &grpc.UnaryServerInfo{FullMethod: method}, func(_ context.Context, _ any) (any, error) {
		return nil, status.Error(codes.NotFound, "asset not found")
	})
	if status.Code(err) != codes.NotFound {
		t.Fatalf("status code = %v, want NotFound", status.Code(err))
	}
	spans = sr.Ended()
	if spans[len(spans)-1].Status().Code != otelcodes.Unset {
		t.Fatalf("expected Unset status on span for client NotFound, got %v", spans[len(spans)-1].Status().Code)
	}

	// 2b. Server-side gRPC error (Unavailable) marks span status Error.
	_, err = interceptor(inCtx, "req", &grpc.UnaryServerInfo{FullMethod: method}, func(_ context.Context, _ any) (any, error) {
		return nil, status.Error(codes.Unavailable, "backend unavailable")
	})
	if status.Code(err) != codes.Unavailable {
		t.Fatalf("status code = %v, want Unavailable", status.Code(err))
	}
	spans = sr.Ended()
	if spans[len(spans)-1].Status().Code != otelcodes.Error {
		t.Fatalf("expected Error status on span for server Unavailable, got %v", spans[len(spans)-1].Status().Code)
	}

	// 3. Panic recovery returns codes.Internal, records metric, and logs stack trace.
	logBuf.Reset()
	_, err = interceptor(inCtx, "req", &grpc.UnaryServerInfo{FullMethod: method}, func(_ context.Context, _ any) (any, error) {
		panic("boom-unary")
	})
	if status.Code(err) != codes.Internal {
		t.Fatalf("panic status code = %v, want Internal", status.Code(err))
	}
	metricsOut = scrapeMetrics(t)
	wantInternalMetric := `grpc_server_handled_total{code="Internal",method="` + method + `",service="` + svc + `"} 1`
	if !strings.Contains(metricsOut, wantInternalMetric) {
		t.Fatalf("expected panic metric %q in /metrics output", wantInternalMetric)
	}
	logOut := logBuf.String()
	if !strings.Contains(logOut, "boom-unary") || !strings.Contains(logOut, "stack") {
		t.Fatalf("expected panic and stack trace in slog output, got: %s", logOut)
	}
}

func TestObservabilityStreamInterceptor_TraceMetricsAndPanic(t *testing.T) {
	sr := setupTestOTel(t)

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	const svc = "asset-vault-stream-test"
	const method = "/dervgen.vault.v1.VaultService/StreamChunk"
	interceptor := ObservabilityStreamInterceptor(svc, logger)

	const wantTraceID = "5bf92f3577b34da6a3ce929d0e0e4737"
	md := metadata.Pairs("traceparent", "00-"+wantTraceID+"-00f067aa0ba902b8-01")
	ss := &fakeServerStream{ctx: metadata.NewIncomingContext(context.Background(), md)}

	// 1. Success passes enriched context through wrapped ServerStream.
	var handlerCtx context.Context
	err := interceptor(nil, ss, &grpc.StreamServerInfo{FullMethod: method}, func(_ any, stream grpc.ServerStream) error {
		handlerCtx = stream.Context()
		return nil
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if handlerCtx == nil {
		t.Fatal("expected wrapped stream context")
	}

	spans := sr.Ended()
	if len(spans) != 1 {
		t.Fatalf("expected 1 span, got %d", len(spans))
	}
	if got := spans[0].SpanContext().TraceID().String(); got != wantTraceID {
		t.Fatalf("stream span traceID = %s, want %s", got, wantTraceID)
	}

	// 2. Panic recovery returns codes.Internal and logs stack trace.
	logBuf.Reset()
	err = interceptor(nil, ss, &grpc.StreamServerInfo{FullMethod: method}, func(_ any, _ grpc.ServerStream) error {
		panic("boom-stream")
	})
	if status.Code(err) != codes.Internal {
		t.Fatalf("stream panic code = %v, want Internal", status.Code(err))
	}
	logOut := logBuf.String()
	if !strings.Contains(logOut, "boom-stream") || !strings.Contains(logOut, "stack") {
		t.Fatalf("expected stream panic and stack in logs, got: %s", logOut)
	}
}

func TestDefaultServerOptions(t *testing.T) {
	optsDefault := DefaultServerOptions(0)
	if len(optsDefault) != 2 {
		t.Fatalf("expected 2 server options, got %d", len(optsDefault))
	}
	srv := grpc.NewServer(optsDefault...)
	srv.Stop()

	optsCustom := DefaultServerOptions(32 << 20)
	if len(optsCustom) != 2 {
		t.Fatalf("expected 2 server options, got %d", len(optsCustom))
	}
	srvCustom := grpc.NewServer(optsCustom...)
	srvCustom.Stop()
}

func TestObservabilityInterceptors_UnimplementedCardinalityAndSinglePanicSpanRecord(t *testing.T) {
	sr := setupTestOTel(t)

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	const svc = "cardinality-and-panic-test"
	unary := ObservabilityUnaryInterceptor(svc, logger)
	stream := ObservabilityStreamInterceptor(svc, logger)

	// 1. Multiple unknown methods returning codes.Unimplemented must bucket to method="_unimplemented".
	for _, badMethod := range []string{
		"/attacker.v1.Scan/ProbeOne",
		"/attacker.v1.Scan/ProbeTwo",
	} {
		_, err := unary(context.Background(), "req", &grpc.UnaryServerInfo{FullMethod: badMethod}, func(_ context.Context, _ any) (any, error) {
			return nil, status.Error(codes.Unimplemented, "method not implemented")
		})
		if status.Code(err) != codes.Unimplemented {
			t.Fatalf("unary code = %v, want Unimplemented", status.Code(err))
		}
	}
	err := stream(nil, &fakeServerStream{ctx: context.Background()}, &grpc.StreamServerInfo{FullMethod: "/attacker.v1.Scan/StreamProbe"}, func(_ any, _ grpc.ServerStream) error {
		return status.Error(codes.Unimplemented, "stream not implemented")
	})
	if status.Code(err) != codes.Unimplemented {
		t.Fatalf("stream code = %v, want Unimplemented", status.Code(err))
	}

	metricsOut := scrapeMetrics(t)
	wantBucketedCounter := `grpc_server_handled_total{code="Unimplemented",method="_unimplemented",service="` + svc + `"} 3`
	if !strings.Contains(metricsOut, wantBucketedCounter) {
		t.Fatalf("expected bucketed Unimplemented metric %q in /metrics", wantBucketedCounter)
	}
	wantBucketedHist := `grpc_server_handling_seconds_count{method="_unimplemented",service="` + svc + `"} 3`
	if !strings.Contains(metricsOut, wantBucketedHist) {
		t.Fatalf("expected bucketed Unimplemented histogram %q in /metrics", wantBucketedHist)
	}
	for _, rawMethod := range []string{"ProbeOne", "ProbeTwo", "StreamProbe"} {
		if strings.Contains(metricsOut, rawMethod) {
			t.Fatalf("raw unimplemented method %q leaked into Prometheus metrics", rawMethod)
		}
	}

	// 2. Recovered panic must record exactly one exception event on the OTel span (no duplicate RecordError).
	_, err = unary(context.Background(), "req", &grpc.UnaryServerInfo{FullMethod: "/svc/PanicUnary"}, func(_ context.Context, _ any) (any, error) {
		panic("single-record-unary")
	})
	if status.Code(err) != codes.Internal {
		t.Fatalf("unary panic code = %v, want Internal", status.Code(err))
	}
	spans := sr.Ended()
	unaryPanicSpan := spans[len(spans)-1]
	if got := len(unaryPanicSpan.Events()); got != 1 {
		t.Fatalf("unary panic span recorded %d events, want exactly 1 (no duplicate RecordError)", got)
	}

	err = stream(nil, &fakeServerStream{ctx: context.Background()}, &grpc.StreamServerInfo{FullMethod: "/svc/PanicStream"}, func(_ any, _ grpc.ServerStream) error {
		panic("single-record-stream")
	})
	if status.Code(err) != codes.Internal {
		t.Fatalf("stream panic code = %v, want Internal", status.Code(err))
	}
	spans = sr.Ended()
	streamPanicSpan := spans[len(spans)-1]
	if got := len(streamPanicSpan.Events()); got != 1 {
		t.Fatalf("stream panic span recorded %d events, want exactly 1 (no duplicate RecordError)", got)
	}
}

func TestFormatPanicErrorAndCustomObservabilityRegistry(t *testing.T) {
	sentinel := errors.New("sentinel panic err")
	wrapped := formatPanicError(sentinel)
	if !errors.Is(wrapped, sentinel) {
		t.Fatalf("expected errors.Is(wrapped, sentinel) == true, got %v", wrapped)
	}

	reg := prometheus.NewRegistry()
	obs, err := NewObservability("custom-reg-svc", slog.New(slog.DiscardHandler), reg)
	if err != nil {
		t.Fatalf("NewObservability: %v", err)
	}
	unary := obs.UnaryServerInterceptor()
	if _, err := unary(context.Background(), "req", &grpc.UnaryServerInfo{FullMethod: "/svc/Ping"}, func(_ context.Context, _ any) (any, error) {
		return "pong", nil
	}); err != nil {
		t.Fatalf("unary call: %v", err)
	}

	w := httptest.NewRecorder()
	promhttp.HandlerFor(reg, promhttp.HandlerOpts{}).ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/metrics", http.NoBody))
	if !strings.Contains(w.Body.String(), `service="custom-reg-svc"`) {
		t.Fatalf("expected custom registry metric, got:\n%s", w.Body.String())
	}
}
