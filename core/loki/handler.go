package loki

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
)

// slogHandler is a slog.Handler that forwards log records to a Loki Client.
type slogHandler struct {
	client *Client
	labels map[string]string
	opts   slog.HandlerOptions
	attrs  []slog.Attr
	groups []string
}

// NewSlogHandler creates a slog.Handler that pushes log records to Loki via
// the provided Client. Labels are attached to every pushed stream. Optional
// slog.HandlerOptions control minimum level and attribute processing.
//
// Panics if client is nil.
func NewSlogHandler(client *Client, labels map[string]string, opts ...slog.HandlerOptions) slog.Handler {
	if client == nil {
		panic("loki: NewSlogHandler called with nil client")
	}
	// Defensive copy of labels to prevent caller mutation.
	labelsCopy := make(map[string]string, len(labels))
	for k, v := range labels {
		labelsCopy[k] = v
	}
	h := &slogHandler{
		client: client,
		labels: labelsCopy,
	}
	if len(opts) > 0 {
		h.opts = opts[0]
	}
	return h
}

// Enabled reports whether the handler handles records at the given level.
func (h *slogHandler) Enabled(_ context.Context, level slog.Level) bool {
	minLevel := slog.LevelInfo
	if h.opts.Level != nil {
		minLevel = h.opts.Level.Level()
	}
	return level >= minLevel
}

// Handle processes a log record by formatting it and pushing it to Loki.
func (h *slogHandler) Handle(ctx context.Context, r slog.Record) error {
	if !h.Enabled(ctx, r.Level) {
		return nil
	}
	var sb strings.Builder

	// Write level and message.
	_, _ = fmt.Fprintf(&sb, "level=%s msg=%q", r.Level.String(), r.Message)

	// Write pre-collected attrs (from WithAttrs).
	for _, a := range h.attrs {
		h.writeAttr(&sb, a)
	}

	// Write record attrs.
	r.Attrs(func(a slog.Attr) bool {
		h.writeAttr(&sb, a)
		return true
	})

	line := sb.String()

	// Merge handler labels with a level label for filtering.
	pushLabels := make(map[string]string, len(h.labels)+1)
	for k, v := range h.labels {
		pushLabels[k] = v
	}
	pushLabels["level"] = r.Level.String()

	return h.client.Push(ctx, pushLabels, line)
}

// WithAttrs returns a new handler with the given attributes pre-collected.
func (h *slogHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	newAttrs := make([]slog.Attr, len(h.attrs), len(h.attrs)+len(attrs))
	copy(newAttrs, h.attrs)
	newAttrs = append(newAttrs, attrs...)
	return &slogHandler{
		client: h.client,
		labels: h.labels,
		opts:   h.opts,
		attrs:  newAttrs,
		groups: h.groups,
	}
}

// WithGroup returns a new handler with the given group name. Subsequent
// attributes will be nested under this group.
func (h *slogHandler) WithGroup(name string) slog.Handler {
	newGroups := make([]string, len(h.groups), len(h.groups)+1)
	copy(newGroups, h.groups)
	newGroups = append(newGroups, name)
	return &slogHandler{
		client: h.client,
		labels: h.labels,
		opts:   h.opts,
		attrs:  h.attrs,
		groups: newGroups,
	}
}

// writeAttr formats a single slog.Attr and appends it to the builder.
func (h *slogHandler) writeAttr(sb *strings.Builder, a slog.Attr) {
	// Resolve LogValuer values.
	val := a.Value
	for val.Kind() == slog.KindLogValuer {
		val = val.LogValuer().LogValue()
	}
	a = slog.Attr{Key: a.Key, Value: val}

	// Skip empty attrs.
	if a.Equal(slog.Attr{}) {
		return
	}

	prefix := ""
	if len(h.groups) > 0 {
		prefix = strings.Join(h.groups, ".") + "."
	}

	if a.Value.Kind() == slog.KindGroup {
		for _, ga := range a.Value.Group() {
			_, _ = fmt.Fprintf(sb, " %s%s.%s=%v", prefix, a.Key, ga.Key, ga.Value)
		}
		return
	}

	_, _ = fmt.Fprintf(sb, " %s%s=%v", prefix, a.Key, a.Value)
}
