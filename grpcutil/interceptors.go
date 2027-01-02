// Package grpcutil provides reusable gRPC server interceptors and default
// server options for DervGen Go services with OpenTelemetry tracing,
// Prometheus RED metrics, panic recovery, and structured slog logging.
package grpcutil

import (
	"context"
	"errors"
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

func newHandledTotalCounter() *prometheus.CounterVec {
	return prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "grpc_server_handled_total",
			Help: "Total number of gRPC server calls completed by service, method, and status code.",
		},
		[]string{"service", "method", "code"},
	)
}

func newHandlingSecondsHistogram() *prometheus.HistogramVec {
	return prometheus.NewHistogramVec(
		prometheus.HistogramOpts{
			Name:    "grpc_server_handling_seconds",
			Help:    "Latency of gRPC server calls in seconds by service and method.",
			Buckets: defaultDurationBuckets,
		},
		[]string{"service", "method"},
	)
}

func initMetrics() {
	metricsOnce.Do(func() {
		handled, err := registerCounterVec(prometheus.DefaultRegisterer, newHandledTotalCounter())
		if err != nil {
			handled = newHandledTotalCounter()
		}
		handling, err := registerHistogramVec(prometheus.DefaultRegisterer, newHandlingSecondsHistogram())
		if err != nil {
			handling = newHandlingSecondsHistogram()
		}
		grpcServerHandledTotal = handled
		grpcServerHandlingSeconds = handling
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

// Observability holds isolated gRPC server interceptor dependencies (service
// name, logger, and Prometheus RED collectors registered on a caller-supplied
// prometheus.Registerer) without relying on package-level global metrics.
type Observability struct {
	logger          *slog.Logger
	handledTotal    *prometheus.CounterVec
	handlingSeconds *prometheus.HistogramVec
	serviceName     string
}

// NewObservability constructs an Observability instance registering gRPC RED
// collectors on reg (defaults to prometheus.DefaultRegisterer when nil).
func NewObservability(serviceName string, logger *slog.Logger, reg prometheus.Registerer) (*Observability, error) {
	if serviceName == "" {
		serviceName = defaultServiceName
	}
	if logger == nil {
		logger = slog.Default()
	}
	if reg == nil {
		reg = prometheus.DefaultRegisterer
	}
	handled, err := registerCounterVec(reg, newHandledTotalCounter())
	if err != nil {
		return nil, err
	}
	handling, err := registerHistogramVec(reg, newHandlingSecondsHistogram())
	if err != nil {
		return nil, err
	}
	return &Observability{
		logger:          logger,
		handledTotal:    handled,
		handlingSeconds: handling,
		serviceName:     serviceName,
	}, nil
}

func registerCounterVec(reg prometheus.Registerer, cv *prometheus.CounterVec) (*prometheus.CounterVec, error) {
	if err := reg.Register(cv); err != nil {
		var are prometheus.AlreadyRegisteredError
		if errors.As(err, &are) {
			if existing, ok := are.ExistingCollector.(*prometheus.CounterVec); ok {
				return existing, nil
			}
		}
		return nil, err
	}
	return cv, nil
}

func registerHistogramVec(reg prometheus.Registerer, hv *prometheus.HistogramVec) (*prometheus.HistogramVec, error) {
	if err := reg.Register(hv); err != nil {
		var are prometheus.AlreadyRegisteredError
		if errors.As(err, &are) {
			if existing, ok := are.ExistingCollector.(*prometheus.HistogramVec); ok {
				return existing, nil
			}
		}
		return nil, err
	}
	return hv, nil
}

func formatPanicError(r any) error {
	if errVal, ok := r.(error); ok {
		return fmt.Errorf("panic: %w", errVal)
	}
	return fmt.Errorf("panic: %v", r)
}

// UnaryServerInterceptor returns a gRPC unary server interceptor backed by o.
func (o *Observability) UnaryServerInterceptor() grpc.UnaryServerInterceptor {
	return newUnaryInterceptor(o.serviceName, o.logger, o.handledTotal, o.handlingSeconds)
}

// StreamServerInterceptor returns a gRPC stream server interceptor backed by o.
func (o *Observability) StreamServerInterceptor() grpc.StreamServerInterceptor {
	return newStreamInterceptor(o.serviceName, o.logger, o.handledTotal, o.handlingSeconds)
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
	return newUnaryInterceptor(serviceName, logger, grpcServerHandledTotal, grpcServerHandlingSeconds)
}

func newUnaryInterceptor(
	serviceName string,
	logger *slog.Logger,
	handledTotal *prometheus.CounterVec,
	handlingSeconds *prometheus.HistogramVec,
) grpc.UnaryServerInterceptor {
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
				panicErr = formatPanicError(r)
				logger.ErrorContext(ctx, "grpc unary panic recovered",
					"service", serviceName,
					"method", info.FullMethod,
					"panic", r,
					"stack", string(debug.Stack()),
				)
			}
			finishServerCall(ctx, span, logger, handledTotal, handlingSeconds, serviceName, info.FullMethod, start, err, panicErr)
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
	return newStreamInterceptor(serviceName, logger, grpcServerHandledTotal, grpcServerHandlingSeconds)
}

func newStreamInterceptor(
	serviceName string,
	logger *slog.Logger,
	handledTotal *prometheus.CounterVec,
	handlingSeconds *prometheus.HistogramVec,
) grpc.StreamServerInterceptor {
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
				panicErr = formatPanicError(r)
				logger.ErrorContext(ctx, "grpc stream panic recovered",
					"service", serviceName,
					"method", info.FullMethod,
					"panic", r,
					"stack", string(debug.Stack()),
				)
			}
			finishServerCall(ctx, span, logger, handledTotal, handlingSeconds, serviceName, info.FullMethod, start, err, panicErr)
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
	handledTotal *prometheus.CounterVec,
	handlingSeconds *prometheus.HistogramVec,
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
	handledTotal.WithLabelValues(serviceName, metricMethod, codeStr).Inc()
	handlingSeconds.WithLabelValues(serviceName, metricMethod).Observe(duration)

	span.SetAttributes(attribute.String("rpc.grpc.status_code", codeStr))
	if err != nil {
		recordErr := err
		if panicErr != nil {
			recordErr = panicErr
		}
		span.RecordError(recordErr)
		if isServerErrorCode(stCode) {
			span.SetStatus(otelcodes.Error, codeStr)
		}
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

// isServerErrorCode implements OpenTelemetry gRPC server semantic conventions:
// only server-side failure codes mark the server span status as Error.
func isServerErrorCode(code codes.Code) bool {
	switch code {
	case codes.Unknown, codes.DeadlineExceeded, codes.Unimplemented, codes.Internal, codes.Unavailable, codes.DataLoss:
		return true
	default:
		return false
	}
}
