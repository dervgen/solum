// Package grpcutil provides reusable gRPC server interceptors and default
// server options for DervGen Go services with OpenTelemetry tracing,
// Prometheus RED metrics, panic recovery, and structured slog logging.
package grpcutil

import (
	"context"
	"fmt"
	"log/slog"
	"runtime/debug"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	otelcodes "go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// DefaultMaxMsgBytes is the default maximum gRPC send/receive message size (16 MiB).
const DefaultMaxMsgBytes = 16 << 20

const (
	defaultServiceName       = "unknown_service"
	unimplementedMethodLabel = "_unimplemented"
)

var (
	metricsOnce sync.Once

	grpcServerHandledTotal    *prometheus.CounterVec
	grpcServerHandlingSeconds *prometheus.HistogramVec

	defaultDurationBuckets = []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10}
)

func initMetrics() {
	metricsOnce.Do(func() {
		grpcServerHandledTotal = prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "grpc_server_handled_total",
				Help: "Total number of gRPC server calls completed by service, method, and status code.",
			},
			[]string{"service", "method", "code"},
		)

		grpcServerHandlingSeconds = prometheus.NewHistogramVec(
			prometheus.HistogramOpts{
				Name:    "grpc_server_handling_seconds",
				Help:    "Latency of gRPC server calls in seconds by service and method.",
				Buckets: defaultDurationBuckets,
			},
			[]string{"service", "method"},
		)

		prometheus.MustRegister(grpcServerHandledTotal, grpcServerHandlingSeconds)
	})
}

// metadataCarrier adapts incoming gRPC metadata.MD to OpenTelemetry's
// propagation.TextMapCarrier interface for W3C traceparent/tracestate extraction.
type metadataCarrier metadata.MD

func (mc metadataCarrier) Get(key string) string {
	vals := metadata.MD(mc).Get(key)
	if len(vals) == 0 {
		return ""
	}
	return vals[0]
}

func (mc metadataCarrier) Set(key, val string) {
	metadata.MD(mc).Set(key, val)
}

func (mc metadataCarrier) Keys() []string {
	keys := make([]string, 0, len(mc))
	for k := range mc {
		keys = append(keys, k)
	}
	return keys
}

// wrappedServerStream overrides Context to propagate the trace-enriched context
// into streaming gRPC handlers.
type wrappedServerStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (w *wrappedServerStream) Context() context.Context {
	return w.ctx
}

// DefaultServerOptions returns standard gRPC server options configuring maximum
// receive and send message sizes. Values <= 0 default to DefaultMaxMsgBytes (16 MiB).
func DefaultServerOptions(maxMsgBytes int) []grpc.ServerOption {
	if maxMsgBytes <= 0 {
		maxMsgBytes = DefaultMaxMsgBytes
	}
	return []grpc.ServerOption{
		grpc.MaxRecvMsgSize(maxMsgBytes),
		grpc.MaxSendMsgSize(maxMsgBytes),
	}
}

// ObservabilityUnaryInterceptor returns a gRPC unary server interceptor that:
//   - extracts W3C traceparent/tracestate from incoming gRPC metadata,
//   - starts an OpenTelemetry server span named "grpc.<method>",
//   - records Prometheus RED metrics (grpc_server_handled_total & grpc_server_handling_seconds),
//   - recovers from panics returning codes.Internal with structured slog error + stack trace,
//   - logs call completion latency and gRPC status code.
func ObservabilityUnaryInterceptor(serviceName string, logger *slog.Logger) grpc.UnaryServerInterceptor {
	if serviceName == "" {
		serviceName = defaultServiceName
	}
	if logger == nil {
		logger = slog.Default()
	}
	initMetrics()

	return func(
		ctx context.Context,
		req any,
		info *grpc.UnaryServerInfo,
		handler grpc.UnaryHandler,
	) (resp any, err error) {
		start := time.Now()
		ctx, span := startServerSpan(ctx, serviceName, info.FullMethod)
		defer func() {
			var panicErr error
			if r := recover(); r != nil {
				err = status.Error(codes.Internal, "internal server error")
				panicErr = fmt.Errorf("panic: %v", r)
				logger.ErrorContext(ctx, "grpc unary panic recovered",
					"service", serviceName,
					"method", info.FullMethod,
					"panic", r,
					"stack", string(debug.Stack()),
				)
			}
			finishServerCall(ctx, span, logger, serviceName, info.FullMethod, start, err, panicErr)
		}()

		return handler(ctx, req)
	}
}

// ObservabilityStreamInterceptor returns a gRPC stream server interceptor with
// the same W3C trace extraction, OpenTelemetry span, Prometheus RED metrics,
// panic recovery, and structured logging as ObservabilityUnaryInterceptor.
func ObservabilityStreamInterceptor(serviceName string, logger *slog.Logger) grpc.StreamServerInterceptor {
	if serviceName == "" {
		serviceName = defaultServiceName
	}
	if logger == nil {
		logger = slog.Default()
	}
	initMetrics()

	return func(
		srv any,
		ss grpc.ServerStream,
		info *grpc.StreamServerInfo,
		handler grpc.StreamHandler,
	) (err error) {
		start := time.Now()
		ctx, span := startServerSpan(ss.Context(), serviceName, info.FullMethod)
		defer func() {
			var panicErr error
			if r := recover(); r != nil {
				err = status.Error(codes.Internal, "internal server error")
				panicErr = fmt.Errorf("panic: %v", r)
				logger.ErrorContext(ctx, "grpc stream panic recovered",
					"service", serviceName,
					"method", info.FullMethod,
					"panic", r,
					"stack", string(debug.Stack()),
				)
			}
			finishServerCall(ctx, span, logger, serviceName, info.FullMethod, start, err, panicErr)
		}()

		wrapped := &wrappedServerStream{
			ServerStream: ss,
			ctx:          ctx,
		}
		return handler(srv, wrapped)
	}
}

func startServerSpan(ctx context.Context, serviceName, fullMethod string) (context.Context, trace.Span) {
	if md, ok := metadata.FromIncomingContext(ctx); ok {
		ctx = otel.GetTextMapPropagator().Extract(ctx, metadataCarrier(md))
	}
	tracer := otel.Tracer(serviceName)
	return tracer.Start(ctx, "grpc."+fullMethod,
		trace.WithSpanKind(trace.SpanKindServer),
		trace.WithAttributes(
			attribute.String("rpc.system", "grpc"),
			attribute.String("rpc.service", serviceName),
			attribute.String("rpc.method", fullMethod),
		),
	)
}

func finishServerCall(
	ctx context.Context,
	span trace.Span,
	logger *slog.Logger,
	serviceName, fullMethod string,
	start time.Time,
	err, panicErr error,
) {
	stCode := status.Code(err)
	codeStr := stCode.String()
	duration := time.Since(start).Seconds()

	metricMethod := fullMethod
	if stCode == codes.Unimplemented {
		metricMethod = unimplementedMethodLabel
	}
	grpcServerHandledTotal.WithLabelValues(serviceName, metricMethod, codeStr).Inc()
	grpcServerHandlingSeconds.WithLabelValues(serviceName, metricMethod).Observe(duration)

	span.SetAttributes(attribute.String("rpc.grpc.status_code", codeStr))
	if err != nil {
		recordErr := err
		if panicErr != nil {
			recordErr = panicErr
		}
		span.RecordError(recordErr)
		span.SetStatus(otelcodes.Error, codeStr)
	}
	span.End()

	if err != nil {
		logger.WarnContext(ctx, "grpc call completed with error",
			"service", serviceName,
			"method", fullMethod,
			"code", codeStr,
			"duration_ms", duration*1000,
			"error", err,
		)
		return
	}
	logger.InfoContext(ctx, "grpc call completed",
		"service", serviceName,
		"method", fullMethod,
		"code", codeStr,
		"duration_ms", duration*1000,
	)
}
