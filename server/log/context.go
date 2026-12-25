package log

import (
	"context"
	"log/slog"
)

type contextKey struct{}

// FromContext retrieves the *slog.Logger stored in the context. If no logger
// is found, the default slog logger is returned.
func FromContext(ctx context.Context) *slog.Logger {
	if l, ok := ctx.Value(contextKey{}).(*slog.Logger); ok {
		return l
	}
	return slog.Default()
}

// WithContext returns a new context with the given logger stored in it.
func WithContext(ctx context.Context, logger *slog.Logger) context.Context {
	return context.WithValue(ctx, contextKey{}, logger)
}
