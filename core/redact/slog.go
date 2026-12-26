package redact

import (
	"context"
	"log/slog"
)

// RedactingHandler wraps any slog.Handler and automatically scrubs secret patterns
// and sensitive keys from messages, string attributes, groups, and error values.
type RedactingHandler struct {
	inner    slog.Handler
	redactor *Redactor
}

// NewSlogHandler returns a slog.Handler wrapping inner with automatic secret redaction.
// If r is nil, a default Redactor is created once and reused across log records.
func NewSlogHandler(inner slog.Handler, r *Redactor) slog.Handler {
	if inner == nil {
		return nil
	}
	if r == nil {
		r = NewRedactor()
	}
	return &RedactingHandler{
		inner:    inner,
		redactor: r,
	}
}

// Enabled delegates level filtering to the wrapped handler.
func (h *RedactingHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.inner.Enabled(ctx, level)
}

// Handle clones r with a redacted message and sanitized attributes before forwarding.
func (h *RedactingHandler) Handle(ctx context.Context, r slog.Record) error {
	clone := slog.NewRecord(r.Time, r.Level, h.redactor.RedactString(r.Message), r.PC)
	r.Attrs(func(a slog.Attr) bool {
		clone.AddAttrs(h.sanitizeAttr(a))
		return true
	})
	return h.inner.Handle(ctx, clone)
}

// WithAttrs sanitizes attrs before attaching them to a derived handler.
func (h *RedactingHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	sanitized := make([]slog.Attr, len(attrs))
	for i, a := range attrs {
		sanitized[i] = h.sanitizeAttr(a)
	}
	return &RedactingHandler{
		inner:    h.inner.WithAttrs(sanitized),
		redactor: h.redactor,
	}
}

// WithGroup returns a derived RedactingHandler scoped to group name.
func (h *RedactingHandler) WithGroup(name string) slog.Handler {
	return &RedactingHandler{
		inner:    h.inner.WithGroup(name),
		redactor: h.redactor,
	}
}

func (h *RedactingHandler) sanitizeAttr(a slog.Attr) slog.Attr {
	a.Value = a.Value.Resolve()
	if IsSensitiveKey(a.Key) {
		return slog.String(a.Key, "[REDACTED]")
	}
	switch a.Value.Kind() {
	case slog.KindString:
		return slog.String(a.Key, h.redactor.RedactString(a.Value.String()))
	case slog.KindGroup:
		group := a.Value.Group()
		out := make([]slog.Attr, len(group))
		for i, sub := range group {
			out[i] = h.sanitizeAttr(sub)
		}
		return slog.GroupAttrs(a.Key, out...)
	case slog.KindAny:
		if errVal, ok := a.Value.Any().(error); ok && errVal != nil {
			return slog.String(a.Key, h.redactor.RedactString(errVal.Error()))
		}
		return slog.Any(a.Key, h.redactor.RedactAny(a.Value.Any()))
	default:
		return a
	}
}
