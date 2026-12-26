package trace

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

type ctxKey int

const (
	ctxKeyTrace ctxKey = iota + 1
	ctxKeySession
	ctxKeyWorkspace
	ctxKeyAttribution
)

// Context holds W3C TraceContext fields and request correlation identifiers.
type Context struct {
	TraceID      string
	SpanID       string
	ParentSpanID string
	TraceFlags   string
	TraceState   string
	RequestID    string
}

// ParseTraceparent parses a W3C traceparent header (`00-<32hex>-<16hex>-<2hex>`).
func ParseTraceparent(hdr string) (traceID, spanID, flags string, ok bool) {
	parts := strings.Split(strings.TrimSpace(strings.ToLower(hdr)), "-")
	if len(parts) != 4 {
		return "", "", "", false
	}
	if len(parts[0]) != 2 || !isHexLower(parts[0]) || parts[0] == "ff" {
		return "", "", "", false
	}
	if len(parts[1]) != 32 || !isHexLower(parts[1]) || isAllZero(parts[1]) {
		return "", "", "", false
	}
	if len(parts[2]) != 16 || !isHexLower(parts[2]) || isAllZero(parts[2]) {
		return "", "", "", false
	}
	if len(parts[3]) != 2 || !isHexLower(parts[3]) {
		return "", "", "", false
	}
	return parts[1], parts[2], parts[3], true
}

// FormatTraceparent encodes traceID, spanID, and flags into a W3C traceparent header value.
func FormatTraceparent(traceID, spanID, flags string) string {
	if flags == "" {
		flags = "01"
	}
	return "00-" + traceID + "-" + spanID + "-" + flags
}

// EnsureTraceContext extracts an inbound W3C traceparent / X-Request-Id or generates a fresh trace and span.
func EnsureTraceContext(r *http.Request) (context.Context, Context) {
	ctx := r.Context()
	if existing, ok := FromContext(ctx); ok && existing.TraceID != "" {
		return ctx, existing
	}

	tc := Context{
		TraceFlags: "01",
		TraceState: sanitizeHeaderToken(r.Header.Get("Tracestate"), 512),
		RequestID:  sanitizeASCIIHeaderToken(r.Header.Get("X-Request-Id"), 64),
	}
	if tid, parentSpan, flags, ok := ParseTraceparent(r.Header.Get("Traceparent")); ok {
		tc.TraceID = tid
		tc.ParentSpanID = parentSpan
		tc.TraceFlags = flags
	} else {
		tc.TraceID = RandomHexID(16)
	}
	tc.SpanID = RandomHexID(8)
	if tc.RequestID == "" {
		tc.RequestID = "req_" + RandomHexID(6)
	}
	return ContextWithTrace(ctx, tc), tc
}

// ContextWithTrace attaches tc to ctx.
func ContextWithTrace(ctx context.Context, tc Context) context.Context {
	return context.WithValue(ctx, ctxKeyTrace, tc)
}

// FromContext retrieves Context from ctx if present.
func FromContext(ctx context.Context) (Context, bool) {
	if ctx == nil {
		return Context{}, false
	}
	tc, ok := ctx.Value(ctxKeyTrace).(Context)
	return tc, ok
}

// ContextWithSession attaches an MCP session identifier to ctx for downstream logging.
func ContextWithSession(ctx context.Context, sessionID string) context.Context {
	if strings.TrimSpace(sessionID) == "" {
		return ctx
	}
	return context.WithValue(ctx, ctxKeySession, sessionID)
}

// SessionFromContext returns the MCP session identifier stored in ctx.
func SessionFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	if v, ok := ctx.Value(ctxKeySession).(string); ok {
		return v
	}
	return ""
}

// ContextWithWorkspace attaches a workspace identifier to ctx for downstream logging.
func ContextWithWorkspace(ctx context.Context, wsID string) context.Context {
	if strings.TrimSpace(wsID) == "" {
		return ctx
	}
	return context.WithValue(ctx, ctxKeyWorkspace, wsID)
}

// WorkspaceFromContext returns the workspace identifier stored in ctx.
func WorkspaceFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	if v, ok := ctx.Value(ctxKeyWorkspace).(string); ok {
		return v
	}
	return ""
}

// InjectHTTPHeaders writes W3C traceparent/tracestate and X-Request-Id headers for outbound HTTP calls.
func InjectHTTPHeaders(ctx context.Context, hdr http.Header) {
	if hdr == nil {
		return
	}
	tc, ok := FromContext(ctx)
	if !ok || tc.TraceID == "" {
		tc = Context{
			TraceID:    RandomHexID(16),
			SpanID:     RandomHexID(8),
			TraceFlags: "01",
			RequestID:  "req_" + RandomHexID(6),
		}
	}
	hdr.Set("Traceparent", FormatTraceparent(tc.TraceID, tc.SpanID, tc.TraceFlags))
	if tc.TraceState != "" {
		hdr.Set("Tracestate", tc.TraceState)
	}
	if tc.RequestID != "" {
		hdr.Set("X-Request-Id", tc.RequestID)
	}
}

// RandomHexID generates a lowercase hex identifier of numBytes random bytes.
// Falls back to monotonic nanosecond entropy if crypto/rand is unavailable, never panicking.
func RandomHexID(numBytes int) string {
	if numBytes <= 0 {
		return ""
	}
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		seed := uint64(time.Now().UnixNano()) ^ fallbackIDSeq.Add(1)
		for i := range buf {
			seed ^= seed << 13
			seed ^= seed >> 7
			seed ^= seed << 17
			buf[i] = byte(seed & 0xff)
		}
	}
	return hex.EncodeToString(buf)
}

var fallbackIDSeq atomic.Uint64

func isHexLower(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func isAllZero(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] != '0' {
			return false
		}
	}
	return true
}

func sanitizeHeaderToken(raw string, maxLen int) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.ContainsAny(trimmed, "\r\n\x00") {
		return ""
	}
	if len(trimmed) > maxLen {
		end := maxLen
		for end > 0 && !utf8.RuneStart(trimmed[end]) {
			end--
		}
		return trimmed[:end]
	}
	return trimmed
}

func sanitizeASCIIHeaderToken(raw string, maxLen int) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || len(trimmed) > maxLen {
		return ""
	}
	for i := 0; i < len(trimmed); i++ {
		c := trimmed[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == ':' || c == '/'
		if !ok {
			return ""
		}
	}
	return trimmed
}

// SpanRecord captures one lightweight HTTP/MCP span for optional OTLP/HTTP export.
type SpanRecord struct {
	StartTime    time.Time
	EndTime      time.Time
	Attrs        map[string]string
	TraceID      string
	SpanID       string
	ParentSpanID string
	Name         string
	Kind         int
	StatusCode   int
}

// OTLPExporter asynchronously exports sampled spans via OTLP/HTTP JSON (`POST /v1/traces`)
// using only Go stdlib, dropping with counters and rate-limited warnings when unavailable.
type OTLPExporter struct {
	workerCtx    context.Context
	lastWarnAt   time.Time
	ch           chan SpanRecord
	done         chan struct{}
	workerStop   context.CancelFunc
	client       *http.Client
	logger       *slog.Logger
	onDropped    atomic.Pointer[func(uint64, string)]
	endpoint     string
	serviceName  string
	serviceVer   string
	droppedSpans atomic.Uint64
	mu           sync.Mutex
	closed       bool
}

// SetDroppedReporter attaches an optional callback invoked when spans are dropped.
func (e *OTLPExporter) SetDroppedReporter(fn func(n uint64, reason string)) {
	if e == nil {
		return
	}
	if fn == nil {
		e.onDropped.Store(nil)
		return
	}
	e.onDropped.Store(&fn)
}

// DroppedCount returns the total number of spans dropped due to queue saturation or export failure.
func (e *OTLPExporter) DroppedCount() uint64 {
	if e == nil {
		return 0
	}
	return e.droppedSpans.Load()
}

func (e *OTLPExporter) recordDropped(n uint64, reason string) {
	if e == nil || n == 0 {
		return
	}
	e.droppedSpans.Add(n)
	if fn := e.onDropped.Load(); fn != nil && *fn != nil {
		(*fn)(n, reason)
	}
}

// NewOTLPExporter starts a non-blocking OTLP/HTTP JSON span exporter.
func NewOTLPExporter(endpoint, serviceName, serviceVer string, logger *slog.Logger) *OTLPExporter {
	ep := strings.TrimRight(strings.TrimSpace(endpoint), "/")
	if ep == "" {
		return nil
	}
	if !strings.HasPrefix(ep, "http://") && !strings.HasPrefix(ep, "https://") {
		ep = "http://" + ep
	}
	if !strings.HasSuffix(ep, "/v1/traces") {
		ep += "/v1/traces"
	}
	if serviceName == "" {
		serviceName = "solum"
	}
	wCtx, wCancel := context.WithCancel(context.Background())
	exp := &OTLPExporter{
		ch:          make(chan SpanRecord, 512),
		done:        make(chan struct{}),
		workerCtx:   wCtx,
		workerStop:  wCancel,
		client:      &http.Client{Timeout: 3 * time.Second},
		logger:      logger,
		endpoint:    ep,
		serviceName: serviceName,
		serviceVer:  serviceVer,
	}
	go exp.run()
	return exp
}

// Emit enqueues span without blocking the caller.
func (e *OTLPExporter) Emit(span SpanRecord) {
	if e == nil {
		return
	}
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return
	}
	dropped := false
	select {
	case e.ch <- span:
	default:
		dropped = true
	}
	e.mu.Unlock()
	if dropped {
		e.recordDropped(1, "queue_full")
	}
}

// Close flushes pending spans until ctx expires and terminates the background worker.
func (e *OTLPExporter) Close(ctx context.Context) {
	if e == nil {
		return
	}
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return
	}
	e.closed = true
	close(e.ch)
	e.mu.Unlock()

	select {
	case <-e.done:
		e.workerStop()
	case <-ctx.Done():
		e.workerStop()
	}
}

func (e *OTLPExporter) run() {
	defer close(e.done)
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	batch := make([]SpanRecord, 0, 32)
	flush := func() {
		if len(batch) == 0 {
			return
		}
		e.sendBatch(batch)
		batch = batch[:0]
	}

	for {
		select {
		case sp, ok := <-e.ch:
			if !ok {
				flush()
				return
			}
			batch = append(batch, sp)
			if len(batch) >= 32 {
				flush()
			}
		case <-ticker.C:
			flush()
		}
	}
}

const (
	otlpAttrKey         = "key"
	otlpAttrValue       = "value"
	otlpAttrStringValue = "stringValue"
)

func (e *OTLPExporter) sendBatch(spans []SpanRecord) {
	otlpSpans := make([]map[string]any, 0, len(spans))
	for i := range spans {
		s := &spans[i]
		attrs := make([]map[string]any, 0, len(s.Attrs))
		for k, v := range s.Attrs {
			attrs = append(attrs, map[string]any{
				otlpAttrKey:   k,
				otlpAttrValue: map[string]any{otlpAttrStringValue: v},
			})
		}
		statusCode := 1 // STATUS_CODE_OK
		if s.StatusCode >= 500 {
			statusCode = 2 // STATUS_CODE_ERROR
		}
		sp := map[string]any{
			"traceId":           s.TraceID,
			"spanId":            s.SpanID,
			"name":              s.Name,
			"kind":              s.Kind,
			"startTimeUnixNano": strconv.FormatInt(s.StartTime.UnixNano(), 10),
			"endTimeUnixNano":   strconv.FormatInt(s.EndTime.UnixNano(), 10),
			"attributes":        attrs,
			"status":            map[string]any{"code": statusCode},
		}
		if s.ParentSpanID != "" {
			sp["parentSpanId"] = s.ParentSpanID
		}
		otlpSpans = append(otlpSpans, sp)
	}

	payload := map[string]any{
		"resourceSpans": []map[string]any{
			{
				"resource": map[string]any{
					"attributes": []map[string]any{
						{otlpAttrKey: "service.name", otlpAttrValue: map[string]any{otlpAttrStringValue: e.serviceName}},
						{otlpAttrKey: "service.version", otlpAttrValue: map[string]any{otlpAttrStringValue: e.serviceVer}},
					},
				},
				"scopeSpans": []map[string]any{
					{
						"scope": map[string]any{"name": "github.com/dervgen/solum/core/trace"},
						"spans": otlpSpans,
					},
				},
			},
		},
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		e.recordDropped(uint64(len(spans)), "marshal_error")
		return
	}
	req, err := http.NewRequestWithContext(e.workerCtx, http.MethodPost, e.endpoint, bytes.NewReader(raw))
	if err != nil {
		e.recordDropped(uint64(len(spans)), "request_error")
		return
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := e.client.Do(req)
	if err != nil {
		e.recordDropped(uint64(len(spans)), "export_error")
		e.warnRateLimited("otlp span export failed", err)
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	_ = resp.Body.Close()
	if resp.StatusCode >= 400 {
		e.recordDropped(uint64(len(spans)), "collector_rejected")
		e.warnRateLimited(fmt.Sprintf("otlp collector rejected spans (status %d)", resp.StatusCode), nil)
	}
}

func (e *OTLPExporter) warnRateLimited(msg string, err error) {
	if e.logger == nil {
		return
	}
	e.mu.Lock()
	now := time.Now()
	if now.Sub(e.lastWarnAt) < time.Minute {
		e.mu.Unlock()
		return
	}
	e.lastWarnAt = now
	e.mu.Unlock()
	if err != nil {
		e.logger.Warn(msg, "endpoint", e.endpoint, "error", err)
	} else {
		e.logger.Warn(msg, "endpoint", e.endpoint)
	}
}
