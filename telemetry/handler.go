package telemetry

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	headerContentType        = "Content-Type"
	headerContentEncoding    = "Content-Encoding"
	headerContentTypeOptions = "X-Content-Type-Options"
	nosniffValue             = "nosniff"
	encodingGzip             = "gzip"
	mimeJSON                 = "application/json; charset=utf-8"
	mimeEventStream          = "text/event-stream"
	defaultHeartbeat         = 15 * time.Second
	severityInfo             = "INFO"
	spanStatusOK             = "OK"
	spanStatusError          = "ERROR"
	keyPartialSuccess        = "partialSuccess"
	internalErrorMessage     = "internal server error"

	errCodeBadRequest           = "TELEMETRY_BAD_REQUEST"
	errCodeForbidden            = "TELEMETRY_FORBIDDEN"
	errCodeNotFound             = "TELEMETRY_NOT_FOUND"
	errCodePayloadTooLarge      = "TELEMETRY_PAYLOAD_TOO_LARGE"
	errCodeUnsupportedMediaType = "TELEMETRY_UNSUPPORTED_MEDIA_TYPE"
	errCodeInternalError        = "TELEMETRY_INTERNAL_ERROR"
)

var errUntrustedScopeHeaders = errors.New("unauthenticated tenant/project scope headers are not trusted")

type apiErrorBody struct {
	Code         string `json:"code"`
	Message      string `json:"message"`
	AgentFixHint string `json:"agent_fix_hint,omitempty"`
}

type apiErrorEnvelope struct {
	Error apiErrorBody `json:"error"`
}

// TenantResolver extracts tenant and project identifiers from an incoming HTTP request.
type TenantResolver func(r *http.Request) (tenantID, projectID string)

// HandlerOptions configures the embeddable telemetry HTTP handler.
//
// By default (TenantResolver == nil and TrustHeaderScope == false), the handler
// runs in fail-closed single-tenant mode and rejects requests carrying
// unauthenticated X-Tenant-ID or X-Project-ID headers with 403 Forbidden.
type HandlerOptions struct {
	TenantResolver    TenantResolver
	CustomAttrPrefix  string
	MaxBodyBytes      int64
	HeartbeatInterval time.Duration
	TrustHeaderScope  bool
}

type handler struct {
	store Store
	opts  HandlerOptions
}

// NewHandler returns a standard net/http.Handler exposing OTLP/HTTP JSON ingest
// endpoints (/otlp/v1/{metrics,traces,logs}) and query/SSE endpoints (/runs/...).
// Callers may mount it at any prefix (e.g. /api/v1/telemetry) using http.StripPrefix.
func NewHandler(store Store, opts HandlerOptions) http.Handler {
	if store == nil {
		store = NewMemoryStore(MemoryStoreOptions{})
	}
	if opts.MaxBodyBytes <= 0 {
		opts.MaxBodyBytes = MaxIngestBodyBytes
	}
	if opts.HeartbeatInterval <= 0 {
		opts.HeartbeatInterval = defaultHeartbeat
	}
	h := &handler{store: store, opts: opts}

	mux := http.NewServeMux()
	mux.HandleFunc("POST /otlp/v1/metrics", h.handleIngestMetrics)
	mux.HandleFunc("POST /otlp/v1/traces", h.handleIngestTraces)
	mux.HandleFunc("POST /otlp/v1/logs", h.handleIngestLogs)
	mux.HandleFunc("POST /v1/metrics", h.handleIngestMetrics)
	mux.HandleFunc("POST /v1/traces", h.handleIngestTraces)
	mux.HandleFunc("POST /v1/logs", h.handleIngestLogs)
	mux.HandleFunc("GET /runs", h.handleListRuns)
	mux.HandleFunc("GET /runs/{id}", h.handleGetRun)
	mux.HandleFunc("DELETE /runs/{id}", h.handleDeleteRun)
	mux.HandleFunc("GET /runs/{id}/scalars", h.handleQueryScalars)
	mux.HandleFunc("GET /runs/{id}/traces", h.handleQuerySpans)
	mux.HandleFunc("GET /runs/{id}/logs", h.handleQueryLogs)
	mux.HandleFunc("GET /runs/{id}/artifacts", h.handleQueryArtifacts)
	mux.HandleFunc("GET /runs/{id}/configs", h.handleGetConfigs)
	mux.HandleFunc("GET /runs/{id}/stream", h.handleStream)
	return mux
}

func extractTelemetryScopeHeaders(r *http.Request) (string, string) {
	org := strings.TrimSpace(r.Header.Get("X-Org-ID"))
	if org == "" {
		org = strings.TrimSpace(r.Header.Get("X-Tenant-ID"))
	}
	ws := strings.TrimSpace(r.Header.Get("X-Workspace-ID"))
	if ws == "" {
		ws = strings.TrimSpace(r.Header.Get("X-Project-ID"))
	}
	return org, ws
}

func (h *handler) resolveScope(r *http.Request) (string, string, error) {
	if h.opts.TenantResolver != nil {
		t, p := h.opts.TenantResolver(r)
		return t, p, nil
	}
	org, ws := extractTelemetryScopeHeaders(r)
	if h.opts.TrustHeaderScope {
		return org, ws, nil
	}
	if org != "" || ws != "" {
		return "", "", errUntrustedScopeHeaders
	}
	return "", "", nil
}

func (h *handler) ingestOptions() IngestOptions {
	return IngestOptions{
		CustomAttrPrefix: h.opts.CustomAttrPrefix,
		EnforceScope:     true,
	}
}

func (h *handler) decodeJSONBody(r *http.Request, dst any) (int, error) {
	defer func() {
		_ = r.Body.Close()
	}()
	if ct := strings.ToLower(strings.TrimSpace(r.Header.Get(headerContentType))); ct != "" &&
		!strings.HasPrefix(ct, "application/json") &&
		!strings.Contains(ct, "+json") {
		return http.StatusUnsupportedMediaType, errors.New("unsupported Content-Type (only application/json OTLP/HTTP payloads are supported; set OTEL_EXPORTER_OTLP_PROTOCOL=http/json)")
	}
	limit := h.opts.MaxBodyBytes
	reader := io.LimitReader(r.Body, limit+1)
	if strings.EqualFold(strings.TrimSpace(r.Header.Get(headerContentEncoding)), encodingGzip) {
		gz, err := gzip.NewReader(reader)
		if err != nil {
			return http.StatusBadRequest, fmt.Errorf("invalid gzip body: %w", err)
		}
		var gzCloser io.ReadCloser = gz
		defer gzCloser.Close()
		reader = io.LimitReader(gz, limit+1)
	}
	data, err := io.ReadAll(reader)
	if err != nil {
		return http.StatusBadRequest, fmt.Errorf("read request body: %w", err)
	}
	if int64(len(data)) > limit {
		return http.StatusRequestEntityTooLarge, fmt.Errorf("payload exceeds %d byte limit", limit)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := dec.Decode(dst); err != nil {
		return http.StatusBadRequest, err
	}
	return http.StatusOK, nil
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set(headerContentTypeOptions, nosniffValue)
	b, err := json.Marshal(payload)
	if err != nil {
		w.Header().Set(headerContentType, mimeJSON)
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":{"code":"TELEMETRY_INTERNAL_ERROR","message":"internal server error"}}`))
		return
	}
	w.Header().Set(headerContentType, mimeJSON)
	w.WriteHeader(status)
	if _, err := w.Write(b); err != nil {
		return
	}
}

func errorCodeForStatus(status int) string {
	switch status {
	case http.StatusBadRequest:
		return errCodeBadRequest
	case http.StatusForbidden:
		return errCodeForbidden
	case http.StatusNotFound:
		return errCodeNotFound
	case http.StatusRequestEntityTooLarge:
		return errCodePayloadTooLarge
	case http.StatusUnsupportedMediaType:
		return errCodeUnsupportedMediaType
	default:
		if status >= http.StatusInternalServerError {
			return errCodeInternalError
		}
		return errCodeBadRequest
	}
}

func writeError(w http.ResponseWriter, status int, msg string) {
	hint := ""
	switch status {
	case http.StatusUnsupportedMediaType:
		hint = "Set Content-Type: application/json and OTEL_EXPORTER_OTLP_PROTOCOL=http/json."
	case http.StatusRequestEntityTooLarge:
		hint = "Split the OTLP batch into smaller payloads or raise HandlerOptions.MaxBodyBytes."
	case http.StatusNotFound:
		msg = "run not found"
		hint = "Verify the run id and tenant/project scope."
	}
	writeErrorWithHint(w, status, errorCodeForStatus(status), msg, hint)
}

func writeErrorWithHint(w http.ResponseWriter, status int, code, msg, fixHint string) {
	if status >= http.StatusInternalServerError {
		code = errCodeInternalError
		msg = internalErrorMessage
		fixHint = "Retry the request or inspect server logs."
	}
	writeJSON(w, status, apiErrorEnvelope{
		Error: apiErrorBody{
			Code:         code,
			Message:      msg,
			AgentFixHint: fixHint,
		},
	})
}

func writeScopeError(w http.ResponseWriter) {
	writeErrorWithHint(
		w,
		http.StatusForbidden,
		errCodeForbidden,
		errUntrustedScopeHeaders.Error(),
		"Configure HandlerOptions.TenantResolver or set TrustHeaderScope=true behind a trusted proxy.",
	)
}

func (h *handler) handleIngestMetrics(w http.ResponseWriter, r *http.Request) {
	tenantID, projectID, scopeErr := h.resolveScope(r)
	if scopeErr != nil {
		writeScopeError(w)
		return
	}
	var req OTLPMetricsRequest
	if status, err := h.decodeJSONBody(r, &req); err != nil {
		if status == http.StatusBadRequest {
			writeError(w, status, "invalid OTLP metrics JSON: "+err.Error())
		} else {
			writeError(w, status, err.Error())
		}
		return
	}
	rejected, err := IngestOTLPMetricsWithOptions(r.Context(), h.store, tenantID, projectID, req, h.ingestOptions())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	partial := map[string]any{}
	if rejected > 0 {
		partial["rejectedDataPoints"] = rejected
		partial["errorMessage"] = "dropped non-finite or empty metric data points"
	}
	writeJSON(w, http.StatusOK, map[string]any{keyPartialSuccess: partial})
}

func (h *handler) handleIngestTraces(w http.ResponseWriter, r *http.Request) {
	tenantID, projectID, scopeErr := h.resolveScope(r)
	if scopeErr != nil {
		writeScopeError(w)
		return
	}
	var req OTLPTracesRequest
	if status, err := h.decodeJSONBody(r, &req); err != nil {
		if status == http.StatusBadRequest {
			writeError(w, status, "invalid OTLP traces JSON: "+err.Error())
		} else {
			writeError(w, status, err.Error())
		}
		return
	}
	if err := IngestOTLPTracesWithOptions(r.Context(), h.store, tenantID, projectID, req, h.ingestOptions()); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{keyPartialSuccess: map[string]any{}})
}

func (h *handler) handleIngestLogs(w http.ResponseWriter, r *http.Request) {
	tenantID, projectID, scopeErr := h.resolveScope(r)
	if scopeErr != nil {
		writeScopeError(w)
		return
	}
	var req OTLPLogsRequest
	if status, err := h.decodeJSONBody(r, &req); err != nil {
		if status == http.StatusBadRequest {
			writeError(w, status, "invalid OTLP logs JSON: "+err.Error())
		} else {
			writeError(w, status, err.Error())
		}
		return
	}
	if err := IngestOTLPLogsWithOptions(r.Context(), h.store, tenantID, projectID, req, h.ingestOptions()); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{keyPartialSuccess: map[string]any{}})
}

func (h *handler) handleListRuns(w http.ResponseWriter, r *http.Request) {
	tenantID, projectID, scopeErr := h.resolveScope(r)
	if scopeErr != nil {
		writeScopeError(w)
		return
	}
	q := r.URL.Query()
	filter := RunFilter{
		TenantID:   tenantID,
		ProjectID:  projectID,
		Query:      q.Get("q"),
		ExactScope: true,
	}
	if v := q.Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			filter.Limit = n
		}
	}
	if v := q.Get("offset"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 {
			filter.Offset = n
		}
	}
	runs, err := h.store.ListRuns(r.Context(), filter)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"runs": runs})
}

func (h *handler) handleGetRun(w http.ResponseWriter, r *http.Request) {
	tenantID, projectID, scopeErr := h.resolveScope(r)
	if scopeErr != nil {
		writeScopeError(w)
		return
	}
	runID := r.PathValue("id")
	run, err := h.store.GetRun(r.Context(), tenantID, projectID, runID)
	if err != nil {
		if errors.Is(err, ErrRunNotFound) {
			writeError(w, http.StatusNotFound, err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"run": run})
}

func (h *handler) handleDeleteRun(w http.ResponseWriter, r *http.Request) {
	tenantID, projectID, scopeErr := h.resolveScope(r)
	if scopeErr != nil {
		writeScopeError(w)
		return
	}
	runID := r.PathValue("id")
	if err := h.store.DeleteRun(r.Context(), tenantID, projectID, runID); err != nil {
		if errors.Is(err, ErrRunNotFound) {
			writeError(w, http.StatusNotFound, err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{attrRunID: runID, "deleted": true})
}

func (h *handler) handleQueryScalars(w http.ResponseWriter, r *http.Request) {
	tenantID, projectID, scopeErr := h.resolveScope(r)
	if scopeErr != nil {
		writeScopeError(w)
		return
	}
	runID := r.PathValue("id")
	q := r.URL.Query()
	const maxAllowedQueryPoints = 100000
	maxPts := DefaultMaxPoints
	if v := q.Get("max_points"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			if n > maxAllowedQueryPoints {
				n = maxAllowedQueryPoints
			}
			maxPts = n
		}
	}
	series, err := h.store.QueryScalars(r.Context(), ScalarQuery{
		TenantID:  tenantID,
		ProjectID: projectID,
		RunID:     runID,
		Tag:       q.Get("tag"),
		MaxPoints: maxPts,
	})
	if err != nil {
		if errors.Is(err, ErrRunNotFound) {
			writeError(w, http.StatusNotFound, err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{attrRunID: runID, "series": series})
}

func (h *handler) handleQuerySpans(w http.ResponseWriter, r *http.Request) {
	tenantID, projectID, scopeErr := h.resolveScope(r)
	if scopeErr != nil {
		writeScopeError(w)
		return
	}
	runID := r.PathValue("id")
	spans, err := h.store.QuerySpans(r.Context(), tenantID, projectID, runID, r.URL.Query().Get("trace_id"))
	if err != nil {
		if errors.Is(err, ErrRunNotFound) {
			writeError(w, http.StatusNotFound, err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{attrRunID: runID, "spans": spans})
}

func (h *handler) handleQueryLogs(w http.ResponseWriter, r *http.Request) {
	tenantID, projectID, scopeErr := h.resolveScope(r)
	if scopeErr != nil {
		writeScopeError(w)
		return
	}
	runID := r.PathValue("id")
	logs, err := h.store.QueryLogs(r.Context(), tenantID, projectID, runID, r.URL.Query().Get("severity"))
	if err != nil {
		if errors.Is(err, ErrRunNotFound) {
			writeError(w, http.StatusNotFound, err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{attrRunID: runID, "logs": logs})
}

func (h *handler) handleQueryArtifacts(w http.ResponseWriter, r *http.Request) {
	tenantID, projectID, scopeErr := h.resolveScope(r)
	if scopeErr != nil {
		writeScopeError(w)
		return
	}
	runID := r.PathValue("id")
	artifacts, err := h.store.QueryArtifacts(r.Context(), tenantID, projectID, runID)
	if err != nil {
		if errors.Is(err, ErrRunNotFound) {
			writeError(w, http.StatusNotFound, err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{attrRunID: runID, "artifacts": artifacts})
}

func (h *handler) handleGetConfigs(w http.ResponseWriter, r *http.Request) {
	tenantID, projectID, scopeErr := h.resolveScope(r)
	if scopeErr != nil {
		writeScopeError(w)
		return
	}
	runID := r.PathValue("id")
	cfg, err := h.store.GetRunConfigs(r.Context(), tenantID, projectID, runID)
	if err != nil {
		if errors.Is(err, ErrRunNotFound) {
			writeError(w, http.StatusNotFound, err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{attrRunID: runID, "configs": cfg})
}

func (h *handler) handleStream(w http.ResponseWriter, r *http.Request) {
	tenantID, projectID, scopeErr := h.resolveScope(r)
	if scopeErr != nil {
		writeScopeError(w)
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}
	runID := r.PathValue("id")
	w.Header().Set(headerContentType, mimeEventStream)
	w.Header().Set(headerContentTypeOptions, nosniffValue)
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.WriteHeader(http.StatusOK)
	flusher.Flush()

	ch, unsub := h.store.Subscribe(tenantID, projectID, runID)
	defer unsub()

	ticker := time.NewTicker(h.opts.HeartbeatInterval)
	defer ticker.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case evt, open := <-ch:
			if !open {
				return
			}
			b, err := json.Marshal(evt)
			if err != nil {
				continue
			}
			if _, err := fmt.Fprintf(w, "event: %s\ndata: %s\n\n", evt.Kind, b); err != nil {
				return
			}
			flusher.Flush()
		case <-ticker.C:
			if _, err := fmt.Fprint(w, ": ping\n\n"); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}

func resolveAttrPrefix(prefix string) string {
	p := strings.TrimRight(strings.TrimSpace(prefix), ".")
	if p == "" {
		return DefaultAttrPrefix
	}
	return p
}

func prefixedAttr(attrs map[string]string, prefix, suffix string) string {
	if len(attrs) == 0 {
		return ""
	}
	return attrs[prefix+"."+suffix]
}

// IngestOTLPMetrics normalizes an OTLP/HTTP JSON metrics payload into scalar points in store.
func IngestOTLPMetrics(ctx context.Context, store Store, tenantID, projectID string, req OTLPMetricsRequest) error {
	_, err := IngestOTLPMetricsWithOptions(ctx, store, tenantID, projectID, req, IngestOptions{})
	return err
}

// IngestOTLPMetricsWithStats normalizes an OTLP/HTTP JSON metrics payload into scalar points in store
// and returns the count of non-finite or empty metric data points dropped during normalization.
func IngestOTLPMetricsWithStats(ctx context.Context, store Store, tenantID, projectID string, req OTLPMetricsRequest) (int64, error) {
	return IngestOTLPMetricsWithOptions(ctx, store, tenantID, projectID, req, IngestOptions{})
}

// IngestOTLPMetricsWithOptions normalizes an OTLP/HTTP JSON metrics payload using opts
// and returns the count of non-finite or empty metric data points dropped during normalization.
func IngestOTLPMetricsWithOptions(ctx context.Context, store Store, tenantID, projectID string, req OTLPMetricsRequest, opts IngestOptions) (int64, error) {
	prefix := resolveAttrPrefix(opts.CustomAttrPrefix)
	var rejected int64
	for _, rm := range req.ResourceMetrics {
		tID, pID, runID, svc, cfg := extractResourceMeta(rm.Resource, tenantID, projectID, prefix, opts.EnforceScope)
		if err := store.UpsertRun(ctx, Run{
			ID:          runID,
			TenantID:    tID,
			ProjectID:   pID,
			ServiceName: svc,
			Configs:     cfg,
		}); err != nil {
			return rejected, err
		}

		var points []ScalarPoint
		for _, sm := range rm.ScopeMetrics {
			for _, metric := range sm.Metrics {
				var dps []OTLPNumberDataPoint
				if metric.Gauge != nil {
					dps = append(dps, metric.Gauge.DataPoints...)
				}
				if metric.Sum != nil {
					dps = append(dps, metric.Sum.DataPoints...)
				}
				for _, dp := range dps {
					val, ok := parseNumberDataPoint(dp)
					if !ok || math.IsNaN(val) || math.IsInf(val, 0) {
						rejected++
						continue
					}
					attrs := attrsToMap(dp.Attributes)
					tag := metric.Name
					if override := firstNonEmpty(attrs[attrTag], prefixedAttr(attrs, prefix, attrTag)); override != "" {
						tag = override
					}
					step := parseStringInt64(firstNonEmpty(attrs[attrStep], prefixedAttr(attrs, prefix, attrStep)))
					ts := parseAnyInt64(dp.TimeUnixNs)
					if ts == 0 {
						ts = time.Now().UTC().UnixNano()
					}
					points = append(points, ScalarPoint{
						Tag:       tag,
						Step:      step,
						Timestamp: ts,
						Value:     val,
					})
				}
				if metric.Histogram != nil {
					var histRejected int64
					points, histRejected = appendHistogramPoints(points, metric.Name, metric.Histogram.DataPoints, prefix)
					rejected += histRejected
				}
			}
		}
		if err := store.AppendScalars(ctx, tID, pID, runID, points); err != nil {
			return rejected, err
		}
	}
	return rejected, nil
}

// IngestOTLPTraces normalizes an OTLP/HTTP JSON traces payload into span records in store.
func IngestOTLPTraces(ctx context.Context, store Store, tenantID, projectID string, req OTLPTracesRequest) error {
	return IngestOTLPTracesWithOptions(ctx, store, tenantID, projectID, req, IngestOptions{})
}

// IngestOTLPTracesWithOptions normalizes an OTLP/HTTP JSON traces payload into span records in store using opts.
func IngestOTLPTracesWithOptions(ctx context.Context, store Store, tenantID, projectID string, req OTLPTracesRequest, opts IngestOptions) error {
	prefix := resolveAttrPrefix(opts.CustomAttrPrefix)
	for _, rs := range req.ResourceSpans {
		tID, pID, runID, svc, cfg := extractResourceMeta(rs.Resource, tenantID, projectID, prefix, opts.EnforceScope)
		if err := store.UpsertRun(ctx, Run{
			ID:          runID,
			TenantID:    tID,
			ProjectID:   pID,
			ServiceName: svc,
			Configs:     cfg,
		}); err != nil {
			return err
		}

		var spans []SpanRecord
		for _, ss := range rs.ScopeSpans {
			for i := range ss.Spans {
				sp := &ss.Spans[i]
				status := spanStatusOK
				if sp.Status != nil {
					status = normalizeSpanStatus(sp.Status)
				}
				spans = append(spans, SpanRecord{
					TraceID:      sp.TraceID,
					SpanID:       sp.SpanID,
					ParentSpanID: sp.ParentSpanID,
					Name:         sp.Name,
					Status:       status,
					StartTimeNs:  parseAnyInt64(sp.StartTimeUnixNs),
					EndTimeNs:    parseAnyInt64(sp.EndTimeUnixNs),
					Attributes:   attrsToMap(sp.Attributes),
				})
			}
		}
		if err := store.AppendSpans(ctx, tID, pID, runID, spans); err != nil {
			return err
		}
	}
	return nil
}

// IngestOTLPLogs normalizes an OTLP/HTTP JSON logs payload into log and artifact records in store.
func IngestOTLPLogs(ctx context.Context, store Store, tenantID, projectID string, req OTLPLogsRequest) error {
	return IngestOTLPLogsWithOptions(ctx, store, tenantID, projectID, req, IngestOptions{})
}

// IngestOTLPLogsWithOptions normalizes an OTLP/HTTP JSON logs payload into log and artifact records in store using opts.
func IngestOTLPLogsWithOptions(ctx context.Context, store Store, tenantID, projectID string, req OTLPLogsRequest, opts IngestOptions) error {
	prefix := resolveAttrPrefix(opts.CustomAttrPrefix)
	for _, rl := range req.ResourceLogs {
		tID, pID, runID, svc, cfg := extractResourceMeta(rl.Resource, tenantID, projectID, prefix, opts.EnforceScope)
		if err := store.UpsertRun(ctx, Run{
			ID:          runID,
			TenantID:    tID,
			ProjectID:   pID,
			ServiceName: svc,
			Configs:     cfg,
		}); err != nil {
			return err
		}

		var logs []LogRecord
		var artifacts []ArtifactRecord
		for _, sl := range rl.ScopeLogs {
			for i := range sl.LogRecords {
				lr := &sl.LogRecords[i]
				attrs := attrsToMap(lr.Attributes)
				ts := parseAnyInt64(lr.TimeUnixNs)
				if ts == 0 {
					ts = time.Now().UTC().UnixNano()
				}
				sev := strings.ToUpper(strings.TrimSpace(lr.SeverityText))
				if sev == "" {
					sev = severityInfo
				}
				logs = append(logs, LogRecord{
					TraceID:     lr.TraceID,
					SpanID:      lr.SpanID,
					Severity:    sev,
					Body:        lr.Body.AsString(),
					TimestampNs: ts,
					Attributes:  attrs,
				})
				if uri := firstNonEmpty(attrs[attrArtifact], attrs[attrResource], prefixedAttr(attrs, prefix, attrResource)); uri != "" {
					artifacts = append(artifacts, ArtifactRecord{
						URI:         uri,
						Tag:         firstNonEmpty(attrs[attrArtifactTag], attrs[attrTag], prefixedAttr(attrs, prefix, attrTag)),
						MediaType:   firstNonEmpty(attrs[attrMediaType], prefixedAttr(attrs, prefix, suffixMediaType)),
						Colorspace:  firstNonEmpty(attrs[attrColorspace], prefixedAttr(attrs, prefix, suffixColorspace)),
						Step:        parseStringInt64(firstNonEmpty(attrs[attrStep], prefixedAttr(attrs, prefix, attrStep))),
						TimestampNs: ts,
						Width:       parseStringUint32(firstNonEmpty(attrs[attrWidth], prefixedAttr(attrs, prefix, suffixWidth))),
						Height:      parseStringUint32(firstNonEmpty(attrs[attrHeight], prefixedAttr(attrs, prefix, suffixHeight))),
						Channels:    parseStringUint32(firstNonEmpty(attrs[attrChannels], prefixedAttr(attrs, prefix, suffixChannels))),
						Metadata:    attrs,
					})
				}
			}
		}
		if err := store.AppendLogs(ctx, tID, pID, runID, logs); err != nil {
			return err
		}
		if err := store.AppendArtifacts(ctx, tID, pID, runID, artifacts); err != nil {
			return err
		}
	}
	return nil
}

func extractResourceMeta(res OTLPResource, fallbackTenant, fallbackProject, prefix string, enforceScope bool) (tenantID, projectID, runID, serviceName string, configs map[string]string) {
	configs = attrsToMap(res.Attributes)
	if enforceScope {
		tenantID = fallbackTenant
		projectID = fallbackProject
	} else {
		tenantID = firstNonEmpty(fallbackTenant, configs[attrTenantID], prefixedAttr(configs, prefix, attrTenantID))
		projectID = firstNonEmpty(fallbackProject, configs[attrProjectID], prefixedAttr(configs, prefix, attrProjectID))
	}
	serviceName = configs[attrService]
	runID = firstNonEmpty(configs[attrRunID], prefixedAttr(configs, prefix, attrRunID), serviceName, DefaultRunID)
	return tenantID, projectID, runID, serviceName, configs
}

func appendHistogramPoints(dst []ScalarPoint, metricName string, dps []OTLPHistogramDataPoint, prefix string) ([]ScalarPoint, int64) {
	var rejected int64
	for i := range dps {
		hdp := &dps[i]
		attrs := attrsToMap(hdp.Attributes)
		tag := metricName
		if override := firstNonEmpty(attrs[attrTag], prefixedAttr(attrs, prefix, attrTag)); override != "" {
			tag = override
		}
		step := parseStringInt64(firstNonEmpty(attrs[attrStep], prefixedAttr(attrs, prefix, attrStep)))
		ts := parseAnyInt64(hdp.TimeUnixNs)
		if ts == 0 {
			ts = time.Now().UTC().UnixNano()
		}
		cnt := parseAnyInt64(hdp.Count)
		dst = append(dst, ScalarPoint{Tag: tag + ".count", Step: step, Timestamp: ts, Value: float64(cnt)})
		if hdp.Sum != nil {
			if math.IsNaN(*hdp.Sum) || math.IsInf(*hdp.Sum, 0) {
				rejected++
			} else {
				dst = append(dst, ScalarPoint{Tag: tag + ".sum", Step: step, Timestamp: ts, Value: *hdp.Sum})
				if cnt > 0 {
					dst = append(dst, ScalarPoint{Tag: tag + ".mean", Step: step, Timestamp: ts, Value: *hdp.Sum / float64(cnt)})
				}
			}
		}
		if hdp.Min != nil {
			if math.IsNaN(*hdp.Min) || math.IsInf(*hdp.Min, 0) {
				rejected++
			} else {
				dst = append(dst, ScalarPoint{Tag: tag + ".min", Step: step, Timestamp: ts, Value: *hdp.Min})
			}
		}
		if hdp.Max != nil {
			if math.IsNaN(*hdp.Max) || math.IsInf(*hdp.Max, 0) {
				rejected++
			} else {
				dst = append(dst, ScalarPoint{Tag: tag + ".max", Step: step, Timestamp: ts, Value: *hdp.Max})
			}
		}
	}
	return dst, rejected
}

func attrsToMap(attrs []OTLPKeyValue) map[string]string {
	if len(attrs) == 0 {
		return nil
	}
	out := make(map[string]string, len(attrs))
	for _, kv := range attrs {
		if kv.Key != "" {
			out[kv.Key] = kv.Value.AsString()
		}
	}
	return out
}

func parseNumberDataPoint(dp OTLPNumberDataPoint) (float64, bool) {
	if dp.AsDouble != nil {
		return *dp.AsDouble, true
	}
	if dp.AsInt != nil {
		return float64(parseAnyInt64(dp.AsInt)), true
	}
	return 0, false
}

func parseAnyInt64(v any) int64 {
	switch x := v.(type) {
	case int64:
		return x
	case int:
		return int64(x)
	case float64:
		return int64(x)
	case json.Number:
		n, err := x.Int64()
		if err != nil {
			return 0
		}
		return n
	case string:
		return parseStringInt64(x)
	default:
		return 0
	}
}

func parseStringInt64(s string) int64 {
	if s == "" {
		return 0
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return 0
	}
	return n
}

func parseStringUint32(s string) uint32 {
	if s == "" {
		return 0
	}
	n, err := strconv.ParseUint(s, 10, 32)
	if err != nil {
		return 0
	}
	return uint32(n)
}

func normalizeSpanStatus(st *OTLPSpanStat) string {
	switch c := st.Code.(type) {
	case string:
		u := strings.ToUpper(c)
		if strings.Contains(u, spanStatusError) || u == "2" {
			return spanStatusError
		}
		return spanStatusOK
	case json.Number:
		if n, err := c.Int64(); err == nil && n == 2 {
			return spanStatusError
		}
		return spanStatusOK
	case float64:
		if int(c) == 2 {
			return spanStatusError
		}
		return spanStatusOK
	case int:
		if c == 2 {
			return spanStatusError
		}
		return spanStatusOK
	default:
		return spanStatusOK
	}
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}
