package trace

import (
	"context"
	"io"
	"log/slog"
	"os"
	"strings"

	"github.com/dervgen/solum/core/redact"
)

// LogConfig controls structured slog emission.
type LogConfig struct {
	Level       string
	Format      string
	ServiceName string
	AddSource   bool
}

type traceContextHandler struct {
	inner slog.Handler
}

func (h *traceContextHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.inner.Enabled(ctx, level)
}

func (h *traceContextHandler) Handle(ctx context.Context, rec slog.Record) error {
	clone := rec.Clone()
	if tc, ok := FromContext(ctx); ok {
		if tc.TraceID != "" {
			clone.AddAttrs(slog.String("trace_id", tc.TraceID))
		}
		if tc.SpanID != "" {
			clone.AddAttrs(slog.String("span_id", tc.SpanID))
		}
		if tc.RequestID != "" {
			clone.AddAttrs(slog.String("request_id", tc.RequestID))
		}
	}
	if sid := SessionFromContext(ctx); sid != "" {
		clone.AddAttrs(slog.String("session_id", sid))
	}
	if attr, ok := AttributionFromContext(ctx); ok {
		if attr.ClientSessionID != "" {
			clone.AddAttrs(slog.String("client_session_id", attr.ClientSessionID))
		}
		if attr.ParentSessionID != "" {
			clone.AddAttrs(slog.String("parent_session_id", attr.ParentSessionID))
		}
		if attr.SubAgentID != "" {
			clone.AddAttrs(slog.String("sub_agent_id", attr.SubAgentID))
		}
		if attr.SubAgentRole != "" {
			clone.AddAttrs(slog.String("sub_agent_role", attr.SubAgentRole))
		}
		if attr.Source != "" {
			clone.AddAttrs(slog.String("attribution_source", string(attr.Source)))
		}
	}
	if wsID := WorkspaceFromContext(ctx); wsID != "" {
		clone.AddAttrs(slog.String("workspace_id", wsID))
	}
	return h.inner.Handle(ctx, clone)
}

func (h *traceContextHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &traceContextHandler{inner: h.inner.WithAttrs(attrs)}
}

func (h *traceContextHandler) WithGroup(name string) slog.Handler {
	return &traceContextHandler{inner: h.inner.WithGroup(name)}
}

// ParseLogLevel parses debug/info/warn/error into slog.Level (defaulting to Info).
func ParseLogLevel(raw string) slog.Level {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "debug":
		return slog.LevelDebug
	case "warn", "warning":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}

// NewLogger constructs a structured slog.Logger with automatic trace context injection and secret redaction.
func NewLogger(cfg LogConfig, out io.Writer, redactor *redact.Redactor, serviceVersion string) *slog.Logger {
	if out == nil {
		out = os.Stderr
	}
	opts := &slog.HandlerOptions{
		Level:     ParseLogLevel(cfg.Level),
		AddSource: cfg.AddSource,
	}
	var base slog.Handler
	if strings.EqualFold(strings.TrimSpace(cfg.Format), "text") ||
		strings.EqualFold(strings.TrimSpace(cfg.Format), "console") {
		base = slog.NewTextHandler(out, opts)
	} else {
		base = slog.NewJSONHandler(out, opts)
	}
	wrapped := &traceContextHandler{
		inner: redact.NewSlogHandler(base, redactor),
	}
	svcName := strings.TrimSpace(cfg.ServiceName)
	if svcName == "" {
		svcName = "solum"
	}
	logger := slog.New(wrapped).With("service", svcName)
	if serviceVersion != "" {
		logger = logger.With("version", serviceVersion)
	}
	return logger
}
