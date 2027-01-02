// Package telemetry provides a zero-frontend, embeddable pure-Go OTLP HTTP/JSON
// ingestion and query library with LTTB downsampling, SSE streaming, offline OTLP JSONL
// replay, and a pluggable Store interface for Layer 1/2 services.
package telemetry

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

const (
	// MaxIngestBodyBytes caps single OTLP HTTP ingestion payloads at 64 MiB.
	MaxIngestBodyBytes int64 = 64 << 20
	// DefaultMaxPoints is the default LTTB downsampling ceiling for scalar queries.
	DefaultMaxPoints = 2000
	// DefaultRunID is used when an OTLP resource omits service/run identifiers.
	DefaultRunID = "default"
	// DefaultAttrPrefix is the neutral default namespace prefix for custom OTLP
	// attributes (e.g. "telemetry.run_id", "telemetry.step") when callers do not
	// configure HandlerOptions.CustomAttrPrefix or IngestOptions.CustomAttrPrefix.
	DefaultAttrPrefix = "telemetry"
	// EventKindResync is emitted over SSE when a slow subscriber drops buffered incremental events.
	EventKindResync = "resync"

	attrRunID        = "run_id"
	attrStep         = "step"
	attrTag          = "tag"
	attrArtifactTag  = "artifact.tag"
	attrProjectID    = "project_id"
	attrTenantID     = "tenant_id"
	attrService      = "service.name"
	attrArtifact     = "artifact.uri"
	attrResource     = "resource_uri"
	attrMediaType    = "artifact.media_type"
	attrColorspace   = "artifact.colorspace"
	attrWidth        = "artifact.width"
	attrHeight       = "artifact.height"
	attrChannels     = "artifact.channels"
	suffixMediaType  = "media_type"
	suffixColorspace = "colorspace"
	suffixWidth      = "width"
	suffixHeight     = "height"
	suffixChannels   = "channels"
)

// IngestOptions configures OTLP attribute normalization during ingestion.
type IngestOptions struct {
	// CustomAttrPrefix is an optional dot-separated attribute namespace prefix
	// (e.g. "acme") consulted alongside standard OTLP attributes
	// ("<prefix>.run_id", "<prefix>.step", "<prefix>.resource_uri", etc.).
	// Defaults to DefaultAttrPrefix ("telemetry") when empty.
	CustomAttrPrefix string
	// EnforceScope prevents falling back to untrusted OTLP resource attributes
	// (tenant_id / project_id) when caller-supplied scope values are empty.
	// Always enabled for HTTP ingestion handlers.
	EnforceScope bool
}

// ErrRunNotFound is returned when a requested run does not exist or is outside the caller's tenant scope.
var ErrRunNotFound = errors.New("telemetry: run not found")

// Run summarizes a tracked telemetry run.
type Run struct {
	CreatedAt   time.Time         `json:"created_at"`
	UpdatedAt   time.Time         `json:"updated_at"`
	Configs     map[string]string `json:"configs,omitempty"`
	ID          string            `json:"id"`
	TenantID    string            `json:"tenant_id,omitempty"`
	ProjectID   string            `json:"project_id,omitempty"`
	ServiceName string            `json:"service_name,omitempty"`
	Status      string            `json:"status"`
}

// ScalarPoint represents one time-series measurement on a run.
type ScalarPoint struct {
	Tag       string  `json:"tag"`
	Step      int64   `json:"step"`
	Timestamp int64   `json:"timestamp_ns"`
	Value     float64 `json:"value"`
}

// SpanRecord represents an OTLP trace span preserving the full 128-bit W3C trace_id.
type SpanRecord struct {
	Attributes   map[string]string `json:"attributes,omitempty"`
	TraceID      string            `json:"trace_id"`
	SpanID       string            `json:"span_id"`
	ParentSpanID string            `json:"parent_span_id,omitempty"`
	Name         string            `json:"name"`
	Status       string            `json:"status,omitempty"`
	StartTimeNs  int64             `json:"start_time_ns"`
	EndTimeNs    int64             `json:"end_time_ns"`
}

// LogRecord represents a structured OTLP log entry.
type LogRecord struct {
	Attributes  map[string]string `json:"attributes,omitempty"`
	TraceID     string            `json:"trace_id,omitempty"`
	SpanID      string            `json:"span_id,omitempty"`
	Severity    string            `json:"severity"`
	Body        string            `json:"body"`
	TimestampNs int64             `json:"timestamp_ns"`
}

// ArtifactRecord references an out-of-band binary artifact (e.g. OpenEXR/PNG) via ResourceURI.
type ArtifactRecord struct {
	Metadata    map[string]string `json:"metadata,omitempty"`
	URI         string            `json:"uri"`
	Tag         string            `json:"tag,omitempty"`
	MediaType   string            `json:"media_type,omitempty"`
	Colorspace  string            `json:"colorspace,omitempty"`
	Step        int64             `json:"step"`
	TimestampNs int64             `json:"timestamp_ns"`
	Width       uint32            `json:"width,omitempty"`
	Height      uint32            `json:"height,omitempty"`
	Channels    uint32            `json:"channels,omitempty"`
}

// Event is pushed to tenant-scoped SSE subscribers on incremental ingestion.
type Event struct {
	Payload   any    `json:"payload"`
	Kind      string `json:"kind"`
	RunID     string `json:"run_id"`
	TenantID  string `json:"tenant_id,omitempty"`
	ProjectID string `json:"project_id,omitempty"`
}

// RunFilter scopes ListRuns queries.
type RunFilter struct {
	TenantID   string
	ProjectID  string
	Query      string
	Limit      int
	Offset     int
	ExactScope bool
}

// ScalarQuery scopes QueryScalars requests.
type ScalarQuery struct {
	TenantID  string
	ProjectID string
	RunID     string
	Tag       string
	MaxPoints int
}

// Store defines the pluggable persistence contract for telemetry ingestion and querying.
type Store interface {
	UpsertRun(ctx context.Context, run Run) error
	GetRun(ctx context.Context, tenantID, projectID, runID string) (Run, error)
	DeleteRun(ctx context.Context, tenantID, projectID, runID string) error
	ListRuns(ctx context.Context, filter RunFilter) ([]Run, error)
	GetRunConfigs(ctx context.Context, tenantID, projectID, runID string) (map[string]string, error)
	AppendScalars(ctx context.Context, tenantID, projectID, runID string, points []ScalarPoint) error
	QueryScalars(ctx context.Context, query ScalarQuery) (map[string][]ScalarPoint, error)
	AppendSpans(ctx context.Context, tenantID, projectID, runID string, spans []SpanRecord) error
	QuerySpans(ctx context.Context, tenantID, projectID, runID, traceID string) ([]SpanRecord, error)
	AppendLogs(ctx context.Context, tenantID, projectID, runID string, logs []LogRecord) error
	QueryLogs(ctx context.Context, tenantID, projectID, runID, severity string) ([]LogRecord, error)
	AppendArtifacts(ctx context.Context, tenantID, projectID, runID string, artifacts []ArtifactRecord) error
	QueryArtifacts(ctx context.Context, tenantID, projectID, runID string) ([]ArtifactRecord, error)
	Subscribe(tenantID, projectID, runID string) (<-chan Event, func())
}

// OTLPArrayValue holds an array of OTLPAnyValue elements.
type OTLPArrayValue struct {
	Values []OTLPAnyValue `json:"values,omitempty"`
}

// OTLPKeyValueList holds a list of OTLPKeyValue pairs inside an OTLPAnyValue.
type OTLPKeyValueList struct {
	Values []OTLPKeyValue `json:"values,omitempty"`
}

// OTLPKeyValue represents an OTLP/JSON KeyValue attribute.
type OTLPKeyValue struct {
	Key   string       `json:"key"`
	Value OTLPAnyValue `json:"value"`
}

// OTLPAnyValue represents an OTLP/JSON AnyValue union.
type OTLPAnyValue struct {
	IntValue    any               `json:"intValue,omitempty"`
	DoubleValue *float64          `json:"doubleValue,omitempty"`
	BoolValue   *bool             `json:"boolValue,omitempty"`
	ArrayValue  *OTLPArrayValue   `json:"arrayValue,omitempty"`
	KvlistValue *OTLPKeyValueList `json:"kvlistValue,omitempty"`
	StringValue string            `json:"stringValue,omitempty"`
	BytesValue  string            `json:"bytesValue,omitempty"`
}

// AsString returns a canonical string representation of an OTLPAnyValue.
func (v OTLPAnyValue) AsString() string {
	if v.StringValue != "" {
		return v.StringValue
	}
	if v.BytesValue != "" {
		return v.BytesValue
	}
	if v.DoubleValue != nil {
		return strconv.FormatFloat(*v.DoubleValue, 'g', -1, 64)
	}
	if v.BoolValue != nil {
		return strconv.FormatBool(*v.BoolValue)
	}
	if v.IntValue != nil {
		switch x := v.IntValue.(type) {
		case string:
			return x
		case json.Number:
			return x.String()
		case float64:
			return strconv.FormatInt(int64(x), 10)
		case int64:
			return strconv.FormatInt(x, 10)
		case int:
			return strconv.Itoa(x)
		default:
			return fmt.Sprint(x)
		}
	}
	if v.ArrayValue != nil {
		parts := make([]string, 0, len(v.ArrayValue.Values))
		for _, elem := range v.ArrayValue.Values {
			parts = append(parts, elem.AsString())
		}
		b, err := json.Marshal(parts)
		if err == nil {
			return string(b)
		}
	}
	if v.KvlistValue != nil {
		m := make(map[string]string, len(v.KvlistValue.Values))
		for _, kv := range v.KvlistValue.Values {
			if kv.Key != "" {
				m[kv.Key] = kv.Value.AsString()
			}
		}
		b, err := json.Marshal(m)
		if err == nil {
			return string(b)
		}
	}
	return ""
}

// OTLPResource represents an OTLP/JSON Resource.
type OTLPResource struct {
	Attributes []OTLPKeyValue `json:"attributes,omitempty"`
}

// OTLPMetricsRequest models the standard OTLP/HTTP JSON ExportMetricsServiceRequest.
type OTLPMetricsRequest struct {
	ResourceMetrics []OTLPResourceMetrics `json:"resourceMetrics"`
}

// OTLPResourceMetrics groups metrics by OTLP Resource.
type OTLPResourceMetrics struct {
	ScopeMetrics []OTLPScopeMetrics `json:"scopeMetrics"`
	Resource     OTLPResource       `json:"resource"`
}

// OTLPScopeMetrics groups metrics by InstrumentationScope.
type OTLPScopeMetrics struct {
	Metrics []OTLPMetric `json:"metrics"`
}

// OTLPMetric models a single OTLP metric (Gauge, Sum, or Histogram).
type OTLPMetric struct {
	Gauge     *OTLPNumberSeries    `json:"gauge,omitempty"`
	Sum       *OTLPNumberSeries    `json:"sum,omitempty"`
	Histogram *OTLPHistogramSeries `json:"histogram,omitempty"`
	Name      string               `json:"name"`
}

// OTLPHistogramSeries holds OTLP HistogramDataPoints.
type OTLPHistogramSeries struct {
	DataPoints []OTLPHistogramDataPoint `json:"dataPoints"`
}

// OTLPHistogramDataPoint models an OTLP HistogramDataPoint.
type OTLPHistogramDataPoint struct {
	Count          any            `json:"count,omitempty"`
	TimeUnixNs     any            `json:"timeUnixNano,omitempty"`
	Sum            *float64       `json:"sum,omitempty"`
	Min            *float64       `json:"min,omitempty"`
	Max            *float64       `json:"max,omitempty"`
	Attributes     []OTLPKeyValue `json:"attributes,omitempty"`
	BucketCounts   []any          `json:"bucketCounts,omitempty"`
	ExplicitBounds []float64      `json:"explicitBounds,omitempty"`
}

// OTLPNumberSeries holds OTLP NumberDataPoints.
type OTLPNumberSeries struct {
	DataPoints []OTLPNumberDataPoint `json:"dataPoints"`
}

// OTLPNumberDataPoint models an OTLP NumberDataPoint.
type OTLPNumberDataPoint struct {
	AsInt      any            `json:"asInt,omitempty"`
	TimeUnixNs any            `json:"timeUnixNano,omitempty"`
	AsDouble   *float64       `json:"asDouble,omitempty"`
	Attributes []OTLPKeyValue `json:"attributes,omitempty"`
}

// OTLPTracesRequest models the standard OTLP/HTTP JSON ExportTraceServiceRequest.
type OTLPTracesRequest struct {
	ResourceSpans []OTLPResourceSpans `json:"resourceSpans"`
}

// OTLPResourceSpans groups spans by OTLP Resource.
type OTLPResourceSpans struct {
	ScopeSpans []OTLPScopeSpans `json:"scopeSpans"`
	Resource   OTLPResource     `json:"resource"`
}

// OTLPScopeSpans groups spans by InstrumentationScope.
type OTLPScopeSpans struct {
	Spans []OTLPSpan `json:"spans"`
}

// OTLPSpan models an OTLP Span.
type OTLPSpan struct {
	StartTimeUnixNs any            `json:"startTimeUnixNano,omitempty"`
	EndTimeUnixNs   any            `json:"endTimeUnixNano,omitempty"`
	Status          *OTLPSpanStat  `json:"status,omitempty"`
	TraceID         string         `json:"traceId"`
	SpanID          string         `json:"spanId"`
	ParentSpanID    string         `json:"parentSpanId,omitempty"`
	Name            string         `json:"name"`
	Attributes      []OTLPKeyValue `json:"attributes,omitempty"`
}

// OTLPSpanStat models OTLP Span Status.
type OTLPSpanStat struct {
	Code    any    `json:"code,omitempty"`
	Message string `json:"message,omitempty"`
}

// OTLPLogsRequest models the standard OTLP/HTTP JSON ExportLogsServiceRequest.
type OTLPLogsRequest struct {
	ResourceLogs []OTLPResourceLogs `json:"resourceLogs"`
}

// OTLPResourceLogs groups logs by OTLP Resource.
type OTLPResourceLogs struct {
	ScopeLogs []OTLPScopeLogs `json:"scopeLogs"`
	Resource  OTLPResource    `json:"resource"`
}

// OTLPScopeLogs groups logs by InstrumentationScope.
type OTLPScopeLogs struct {
	LogRecords []OTLPLogRecord `json:"logRecords"`
}

// OTLPLogRecord models an OTLP LogRecord.
type OTLPLogRecord struct {
	TimeUnixNs   any            `json:"timeUnixNano,omitempty"`
	Body         OTLPAnyValue   `json:"body"`
	TraceID      string         `json:"traceId,omitempty"`
	SpanID       string         `json:"spanId,omitempty"`
	SeverityText string         `json:"severityText,omitempty"`
	Attributes   []OTLPKeyValue `json:"attributes,omitempty"`
}

// OTLPJSONLEnvelope wraps a single OTLP signal line in an offline .otlp.jsonl file.
type OTLPJSONLEnvelope struct {
	ResourceMetrics []OTLPResourceMetrics `json:"resourceMetrics,omitempty"`
	ResourceSpans   []OTLPResourceSpans   `json:"resourceSpans,omitempty"`
	ResourceLogs    []OTLPResourceLogs    `json:"resourceLogs,omitempty"`
}

// WriteOTLPJSONL writes one OTLP JSONL record line (metrics, traces, or logs) to w.
func WriteOTLPJSONL(w io.Writer, env OTLPJSONLEnvelope) error {
	b, err := json.Marshal(env)
	if err != nil {
		return fmt.Errorf("telemetry: marshal otlp jsonl: %w", err)
	}
	b = append(b, '\n')
	_, err = w.Write(b)
	return err
}

// IngestOTLPJSONL reads an offline .otlp.jsonl stream and ingests all valid lines into store.
func IngestOTLPJSONL(ctx context.Context, r io.Reader, store Store, tenantID, projectID string) (int, error) {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)
	ingested := 0
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var env OTLPJSONLEnvelope
		dec := json.NewDecoder(strings.NewReader(line))
		dec.UseNumber()
		if err := dec.Decode(&env); err != nil {
			return ingested, fmt.Errorf("telemetry: parse otlp jsonl line %d: %w", ingested+1, err)
		}
		if len(env.ResourceMetrics) > 0 {
			if err := IngestOTLPMetrics(ctx, store, tenantID, projectID, OTLPMetricsRequest{ResourceMetrics: env.ResourceMetrics}); err != nil {
				return ingested, err
			}
		}
		if len(env.ResourceSpans) > 0 {
			if err := IngestOTLPTraces(ctx, store, tenantID, projectID, OTLPTracesRequest{ResourceSpans: env.ResourceSpans}); err != nil {
				return ingested, err
			}
		}
		if len(env.ResourceLogs) > 0 {
			if err := IngestOTLPLogs(ctx, store, tenantID, projectID, OTLPLogsRequest{ResourceLogs: env.ResourceLogs}); err != nil {
				return ingested, err
			}
		}
		ingested++
	}
	if err := scanner.Err(); err != nil {
		return ingested, fmt.Errorf("telemetry: scan otlp jsonl: %w", err)
	}
	return ingested, nil
}
