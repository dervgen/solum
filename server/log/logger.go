// Package log provides structured logging built on Go's log/slog with
// functional options, JSON/text format selection, and optional OpenTelemetry
// trace context injection.
package log

import (
	"context"
	"io"
	"log/slog"
	"os"

	"github.com/dervgen/solum/core/httpmw"
	"github.com/dervgen/solum/core/redact"
	solumtrace "github.com/dervgen/solum/core/trace"
	"go.opentelemetry.io/otel/trace"
)

// Config holds logger configuration values.
type Config struct {
	// Output is the writer for log output. Defaults to os.Stdout.
	Output io.Writer

	// Redactor optionally scrubs secrets from log messages and attributes.
	Redactor *redact.Redactor

	// Format selects the output format: "json" or "text". Defaults to "json".
	Format string

	// Level is the minimum log level. Defaults to slog.LevelInfo.
	Level slog.Level

	// AddSource includes source file information in log records.
	AddSource bool

	// TraceContext enables automatic extraction of trace_id and span_id from context.
	TraceContext bool
}

// Option is a functional option for configuring the logger.
type Option func(*Config)

// WithJSON sets the output format to JSON.
func WithJSON() Option {
	return func(c *Config) {
		c.Format = "json"
	}
}

// WithText sets the output format to plain text.
func WithText() Option {
	return func(c *Config) {
		c.Format = "text"
	}
}

// WithLevel sets the minimum log level.
func WithLevel(level slog.Level) Option {
	return func(c *Config) {
		c.Level = level
	}
}

// WithOutput sets the log output writer.
func WithOutput(w io.Writer) Option {
	return func(c *Config) {
		c.Output = w
	}
}

// WithSource enables source file location in log records.
func WithSource() Option {
	return func(c *Config) {
		c.AddSource = true
	}
}

// WithTraceContext enables automatic injection of trace_id and span_id
// attributes from the OpenTelemetry span (or zero-dependency core/trace
// fallback) in the context into every log record.
func WithTraceContext() Option {
	return func(c *Config) {
		c.TraceContext = true
	}
}

// WithRedactor wraps the slog handler with automatic secret redaction.
// Passing nil installs redact.NewRedactor().
func WithRedactor(r *redact.Redactor) Option {
	return func(c *Config) {
		if r == nil {
			r = redact.NewRedactor()
		}
		c.Redactor = r
	}
}

// New creates a new *slog.Logger configured with the provided options.
// When no options are specified, defaults to JSON format, Info level, writing to stdout.
func New(opts ...Option) *slog.Logger {
	cfg := &Config{
		Level:  slog.LevelInfo,
		Format: "json",
		Output: os.Stdout,
	}

	for _, opt := range opts {
		opt(cfg)
	}

	handlerOpts := &slog.HandlerOptions{
		Level:     cfg.Level,
		AddSource: cfg.AddSource,
	}

	var handler slog.Handler
	switch cfg.Format {
	case "text":
		handler = slog.NewTextHandler(cfg.Output, handlerOpts)
	default:
		handler = slog.NewJSONHandler(cfg.Output, handlerOpts)
	}

	if cfg.TraceContext {
		handler = &traceContextHandler{inner: handler}
	}
	if cfg.Redactor != nil {
		handler = redact.NewSlogHandler(handler, cfg.Redactor)
	}

	return slog.New(handler)
}

// traceContextHandler wraps a slog.Handler to inject OpenTelemetry trace_id
// and span_id into every log record that has an active span in its context.
type traceContextHandler struct {
	inner slog.Handler
}

func (h *traceContextHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.inner.Enabled(ctx, level)
}

func (h *traceContextHandler) Handle(ctx context.Context, r slog.Record) error {
	if ctx == nil {
		return h.inner.Handle(ctx, r)
	}
	span := trace.SpanFromContext(ctx)
	spanCtx := span.SpanContext()
	var traceID, spanID string
	if span.IsRecording() || spanCtx.HasTraceID() || spanCtx.HasSpanID() {
		if spanCtx.HasTraceID() {
			traceID = spanCtx.TraceID().String()
		}
		if spanCtx.HasSpanID() {
			spanID = spanCtx.SpanID().String()
		}
	}
	reqID := httpmw.RequestIDFromContext(ctx)
	if traceID == "" || spanID == "" || reqID == "" {
		if tc, ok := solumtrace.FromContext(ctx); ok {
			if traceID == "" {
				traceID = tc.TraceID
			}
			if spanID == "" {
				spanID = tc.SpanID
			}
			if reqID == "" {
				reqID = tc.RequestID
			}
		}
	}
	if traceID == "" && spanID == "" && reqID == "" {
		return h.inner.Handle(ctx, r)
	}

	// Clone before adding attributes so shared slog.Record instances are never mutated.
	cloned := r.Clone()
	if traceID != "" {
		cloned.AddAttrs(slog.String("trace_id", traceID))
	}
	if spanID != "" {
		cloned.AddAttrs(slog.String("span_id", spanID))
	}
	if reqID != "" {
		cloned.AddAttrs(slog.String("request_id", reqID))
	}
	return h.inner.Handle(ctx, cloned)
}

func (h *traceContextHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &traceContextHandler{inner: h.inner.WithAttrs(attrs)}
}

func (h *traceContextHandler) WithGroup(name string) slog.Handler {
	return &traceContextHandler{inner: h.inner.WithGroup(name)}
}
