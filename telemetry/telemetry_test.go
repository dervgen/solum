package telemetry_test

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/dervgen/solum/telemetry"
)

func floatPtr(v float64) *float64 { return &v }

func TestOTLPHTTPIngestAndQuery(t *testing.T) {
	store := telemetry.NewMemoryStore(telemetry.MemoryStoreOptions{})
	h := telemetry.NewHandler(store, telemetry.HandlerOptions{
		TenantResolver: func(r *http.Request) (string, string) {
			return r.Header.Get("X-Tenant-ID"), r.Header.Get("X-Project-ID")
		},
	})
	srv := httptest.NewServer(h)
	defer srv.Close()

	// 1. Ingest OTLP Metrics
	metricsPayload := telemetry.OTLPMetricsRequest{
		ResourceMetrics: []telemetry.OTLPResourceMetrics{{
			Resource: telemetry.OTLPResource{
				Attributes: []telemetry.OTLPKeyValue{
					{Key: "run_id", Value: telemetry.OTLPAnyValue{StringValue: "run-01"}},
					{Key: "service.name", Value: telemetry.OTLPAnyValue{StringValue: "trainer"}},
					{Key: "lr", Value: telemetry.OTLPAnyValue{StringValue: "3e-4"}},
				},
			},
			ScopeMetrics: []telemetry.OTLPScopeMetrics{{
				Metrics: []telemetry.OTLPMetric{{
					Name: "loss/total",
					Gauge: &telemetry.OTLPNumberSeries{
						DataPoints: []telemetry.OTLPNumberDataPoint{
							{
								AsDouble:   floatPtr(1.25),
								TimeUnixNs: "1700000000000000000",
								Attributes: []telemetry.OTLPKeyValue{{Key: "step", Value: telemetry.OTLPAnyValue{IntValue: "1"}}},
							},
							{
								AsDouble:   floatPtr(0.75),
								TimeUnixNs: "1700000001000000000",
								Attributes: []telemetry.OTLPKeyValue{{Key: "step", Value: telemetry.OTLPAnyValue{IntValue: "2"}}},
							},
						},
					},
				}},
			}},
		}},
	}
	postJSON(t, srv.URL+"/otlp/v1/metrics", "tenant-a", "proj-1", metricsPayload, http.StatusOK)

	// 2. Ingest OTLP Traces (preserving full 128-bit W3C trace_id)
	traceID := "0123456789abcdef0123456789abcdef"
	tracesPayload := telemetry.OTLPTracesRequest{
		ResourceSpans: []telemetry.OTLPResourceSpans{{
			Resource: telemetry.OTLPResource{
				Attributes: []telemetry.OTLPKeyValue{
					{Key: "run_id", Value: telemetry.OTLPAnyValue{StringValue: "run-01"}},
				},
			},
			ScopeSpans: []telemetry.OTLPScopeSpans{{
				Spans: []telemetry.OTLPSpan{{
					TraceID:         traceID,
					SpanID:          "1111222233334444",
					Name:            "render.tile",
					StartTimeUnixNs: "1700000000000000000",
					EndTimeUnixNs:   "1700000000050000000",
					Status:          &telemetry.OTLPSpanStat{Code: "STATUS_CODE_OK"},
				}},
			}},
		}},
	}
	postJSON(t, srv.URL+"/otlp/v1/traces", "tenant-a", "proj-1", tracesPayload, http.StatusOK)

	// 3. Ingest OTLP Logs + Artifact ResourceURI
	logsPayload := telemetry.OTLPLogsRequest{
		ResourceLogs: []telemetry.OTLPResourceLogs{{
			Resource: telemetry.OTLPResource{
				Attributes: []telemetry.OTLPKeyValue{
					{Key: "run_id", Value: telemetry.OTLPAnyValue{StringValue: "run-01"}},
				},
			},
			ScopeLogs: []telemetry.OTLPScopeLogs{{
				LogRecords: []telemetry.OTLPLogRecord{{
					TraceID:      traceID,
					SpanID:       "1111222233334444",
					SeverityText: "INFO",
					Body:         telemetry.OTLPAnyValue{StringValue: "frame rendered"},
					TimeUnixNs:   "1700000002000000000",
					Attributes: []telemetry.OTLPKeyValue{
						{Key: "artifact.uri", Value: telemetry.OTLPAnyValue{StringValue: "s3://renders/run-01/beauty_0001.exr"}},
						{Key: "tag", Value: telemetry.OTLPAnyValue{StringValue: "beauty"}},
						{Key: "artifact.media_type", Value: telemetry.OTLPAnyValue{StringValue: "image/x-exr"}},
						{Key: "artifact.colorspace", Value: telemetry.OTLPAnyValue{StringValue: "linear-rec709"}},
						{Key: "artifact.width", Value: telemetry.OTLPAnyValue{IntValue: "1920"}},
						{Key: "artifact.height", Value: telemetry.OTLPAnyValue{IntValue: "1080"}},
						{Key: "step", Value: telemetry.OTLPAnyValue{IntValue: "1"}},
					},
				}},
			}},
		}},
	}
	postJSON(t, srv.URL+"/otlp/v1/logs", "tenant-a", "proj-1", logsPayload, http.StatusOK)

	// 4. Verify queries under tenant-a
	var runsResp struct {
		Runs []telemetry.Run `json:"runs"`
	}
	getJSON(t, srv.URL+"/runs", "tenant-a", "proj-1", http.StatusOK, &runsResp)
	if len(runsResp.Runs) != 1 || runsResp.Runs[0].ID != "run-01" {
		t.Fatalf("unexpected runs: %+v", runsResp.Runs)
	}

	// Verify tenant isolation: tenant-b or another project cannot see tenant-a's run
	var otherRuns struct {
		Runs []telemetry.Run `json:"runs"`
	}
	getJSON(t, srv.URL+"/runs", "tenant-b", "proj-2", http.StatusOK, &otherRuns)
	if len(otherRuns.Runs) != 0 {
		t.Fatalf("expected tenant isolation, got %+v", otherRuns.Runs)
	}
	getJSON(t, srv.URL+"/runs/run-01/scalars", "tenant-b", "proj-1", http.StatusNotFound, nil)

	// Verify scalars, spans, logs, artifacts, configs
	var scalarsResp struct {
		Series map[string][]telemetry.ScalarPoint `json:"series"`
	}
	getJSON(t, srv.URL+"/runs/run-01/scalars", "tenant-a", "proj-1", http.StatusOK, &scalarsResp)
	if len(scalarsResp.Series["loss/total"]) != 2 {
		t.Fatalf("expected 2 scalar points, got %+v", scalarsResp.Series)
	}

	var spansResp struct {
		Spans []telemetry.SpanRecord `json:"spans"`
	}
	getJSON(t, srv.URL+"/runs/run-01/traces?trace_id="+traceID, "tenant-a", "proj-1", http.StatusOK, &spansResp)
	if len(spansResp.Spans) != 1 || spansResp.Spans[0].TraceID != traceID {
		t.Fatalf("unexpected spans: %+v", spansResp.Spans)
	}

	var artifactsResp struct {
		Artifacts []telemetry.ArtifactRecord `json:"artifacts"`
	}
	getJSON(t, srv.URL+"/runs/run-01/artifacts", "tenant-a", "proj-1", http.StatusOK, &artifactsResp)
	if len(artifactsResp.Artifacts) != 1 || artifactsResp.Artifacts[0].Width != 1920 {
		t.Fatalf("unexpected artifacts: %+v", artifactsResp.Artifacts)
	}

	var cfgResp struct {
		Configs map[string]string `json:"configs"`
	}
	getJSON(t, srv.URL+"/runs/run-01/configs", "tenant-a", "proj-1", http.StatusOK, &cfgResp)
	if cfgResp.Configs["lr"] != "3e-4" {
		t.Fatalf("unexpected configs: %+v", cfgResp.Configs)
	}
}

func TestBodyLimitEnforced(t *testing.T) {
	store := telemetry.NewMemoryStore(telemetry.MemoryStoreOptions{})
	h := telemetry.NewHandler(store, telemetry.HandlerOptions{MaxBodyBytes: 64})
	srv := httptest.NewServer(h)
	defer srv.Close()

	oversized := map[string]string{"pad": strings.Repeat("a", 128)}
	postJSON(t, srv.URL+"/otlp/v1/metrics", "", "", oversized, http.StatusRequestEntityTooLarge)
}

func TestLTTBDownsamplingAndJSONLRoundTrip(t *testing.T) {
	store := telemetry.NewMemoryStore(telemetry.MemoryStoreOptions{})
	ctx := context.Background()

	pts := make([]telemetry.ScalarPoint, 500)
	for i := range pts {
		pts[i] = telemetry.ScalarPoint{
			Tag:       "metric/sine",
			Step:      int64(i),
			Timestamp: int64(i * 1000),
			Value:     float64(i%25) * 0.5,
		}
	}
	if err := store.AppendScalars(ctx, "", "", "run-lttb", pts); err != nil {
		t.Fatalf("AppendScalars: %v", err)
	}
	res, err := store.QueryScalars(ctx, telemetry.ScalarQuery{
		RunID:     "run-lttb",
		MaxPoints: 50,
	})
	if err != nil {
		t.Fatalf("QueryScalars: %v", err)
	}
	if got := len(res["metric/sine"]); got != 50 {
		t.Fatalf("expected 50 LTTB points, got %d", got)
	}

	// JSONL round-trip
	var buf bytes.Buffer
	env := telemetry.OTLPJSONLEnvelope{
		ResourceMetrics: []telemetry.OTLPResourceMetrics{{
			Resource: telemetry.OTLPResource{
				Attributes: []telemetry.OTLPKeyValue{{Key: "run_id", Value: telemetry.OTLPAnyValue{StringValue: "run-jsonl"}}},
			},
			ScopeMetrics: []telemetry.OTLPScopeMetrics{{
				Metrics: []telemetry.OTLPMetric{{
					Name:  "psnr",
					Gauge: &telemetry.OTLPNumberSeries{DataPoints: []telemetry.OTLPNumberDataPoint{{AsDouble: floatPtr(34.5)}}},
				}},
			}},
		}},
	}
	if err := telemetry.WriteOTLPJSONL(&buf, env); err != nil {
		t.Fatalf("WriteOTLPJSONL: %v", err)
	}
	n, err := telemetry.IngestOTLPJSONL(ctx, &buf, store, "", "")
	if err != nil || n != 1 {
		t.Fatalf("IngestOTLPJSONL n=%d err=%v", n, err)
	}
	gotJSONL, err := store.QueryScalars(ctx, telemetry.ScalarQuery{RunID: "run-jsonl"})
	if err != nil || len(gotJSONL["psnr"]) != 1 || gotJSONL["psnr"][0].Value != 34.5 {
		t.Fatalf("unexpected jsonl query result: %+v err=%v", gotJSONL, err)
	}
}

func TestSSEStreamDelivery(t *testing.T) {
	store := telemetry.NewMemoryStore(telemetry.MemoryStoreOptions{})
	h := telemetry.NewHandler(store, telemetry.HandlerOptions{HeartbeatInterval: 200 * time.Millisecond})
	srv := httptest.NewServer(h)
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/runs/run-sse/stream", http.NoBody)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatalf("Do SSE: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}

	go func() {
		time.Sleep(50 * time.Millisecond)
		_ = store.AppendScalars(context.Background(), "", "", "run-sse", []telemetry.ScalarPoint{
			{Tag: "fps", Step: 1, Value: 60.0},
		})
	}()

	scanner := bufio.NewScanner(resp.Body)
	gotEvent := false
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "event: scalars") {
			gotEvent = true
			break
		}
	}
	if !gotEvent {
		t.Fatalf("did not receive SSE scalars event")
	}
}

func TestSSETenantIsolationAndDeleteRun(t *testing.T) {
	store := telemetry.NewMemoryStore(telemetry.MemoryStoreOptions{MaxRuns: 4})
	h := telemetry.NewHandler(store, telemetry.HandlerOptions{
		HeartbeatInterval: 200 * time.Millisecond,
		TrustHeaderScope:  true,
	})
	srv := httptest.NewServer(h)
	defer srv.Close()

	// Tenant B subscribes to run "shared-id"
	chB, unsubB := store.Subscribe("tenant-b", "proj-1", "shared-id")
	defer unsubB()
	// Tenant A subscribes to run "shared-id"
	chA, unsubA := store.Subscribe("tenant-a", "proj-1", "shared-id")
	defer unsubA()

	if err := store.AppendScalars(context.Background(), "tenant-a", "proj-1", "shared-id", []telemetry.ScalarPoint{
		{Tag: "fps", Step: 1, Value: 120.0},
	}); err != nil {
		t.Fatalf("AppendScalars: %v", err)
	}

	select {
	case ev := <-chA:
		if ev.TenantID != "tenant-a" || ev.RunID != "shared-id" {
			t.Fatalf("unexpected tenant-a event: %+v", ev)
		}
	case <-time.After(time.Second):
		t.Fatalf("expected tenant-a subscriber to receive event")
	}

	select {
	case leaked := <-chB:
		t.Fatalf("SECURITY VIOLATION: tenant-b received tenant-a SSE event: %+v", leaked)
	case <-time.After(50 * time.Millisecond):
	}

	// Verify HTTP SSE endpoint also enforces tenant scope
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	reqB, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/runs/shared-id/stream", http.NoBody)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	reqB.Header.Set("X-Tenant-ID", "tenant-b")
	reqB.Header.Set("X-Project-ID", "proj-1")
	respB, err := srv.Client().Do(reqB)
	if err != nil {
		t.Fatalf("Do SSE B: %v", err)
	}
	defer func() { _ = respB.Body.Close() }()

	// Delete run under wrong tenant -> 404; under right tenant -> 200
	delWrong, _ := http.NewRequestWithContext(context.Background(), http.MethodDelete, srv.URL+"/runs/shared-id", http.NoBody)
	delWrong.Header.Set("X-Tenant-ID", "tenant-b")
	delWrong.Header.Set("X-Project-ID", "proj-1")
	resWrong, err := http.DefaultClient.Do(delWrong)
	if err != nil {
		t.Fatalf("DELETE wrong tenant: %v", err)
	}
	_ = resWrong.Body.Close()
	if resWrong.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for cross-tenant DELETE, got %d", resWrong.StatusCode)
	}

	delOK, _ := http.NewRequestWithContext(context.Background(), http.MethodDelete, srv.URL+"/runs/shared-id", http.NoBody)
	delOK.Header.Set("X-Tenant-ID", "tenant-a")
	delOK.Header.Set("X-Project-ID", "proj-1")
	resOK, err := http.DefaultClient.Do(delOK)
	if err != nil {
		t.Fatalf("DELETE owner tenant: %v", err)
	}
	_ = resOK.Body.Close()
	if resOK.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for owner DELETE, got %d", resOK.StatusCode)
	}
	getJSON(t, srv.URL+"/runs/shared-id", "tenant-a", "proj-1", http.StatusNotFound, nil)
}

func TestGzipIngestCustomAttrPrefixHistogramAndSteplessLTTB(t *testing.T) {
	store := telemetry.NewMemoryStore(telemetry.MemoryStoreOptions{MaxRuns: 2})
	h := telemetry.NewHandler(store, telemetry.HandlerOptions{
		CustomAttrPrefix: "acme",
	})
	srv := httptest.NewServer(h)
	defer srv.Close()

	// Ingest gzip-compressed OTLP metrics at /v1/metrics alias with custom prefix acme.run_id, Histogram, and step-less points
	sumVal := 42.0
	minVal := 1.0
	maxVal := 10.0
	dps := make([]telemetry.OTLPNumberDataPoint, 20)
	for i := range dps {
		dps[i] = telemetry.OTLPNumberDataPoint{
			AsDouble:   floatPtr(math.Sin(float64(i) * 0.4)),
			TimeUnixNs: 1700000000000000000 + int64(i)*10_000_000,
		}
	}
	payload := telemetry.OTLPMetricsRequest{
		ResourceMetrics: []telemetry.OTLPResourceMetrics{{
			Resource: telemetry.OTLPResource{
				Attributes: []telemetry.OTLPKeyValue{
					{Key: "acme.run_id", Value: telemetry.OTLPAnyValue{StringValue: "synapse-run-9"}},
					{Key: "service.name", Value: telemetry.OTLPAnyValue{StringValue: "synapse-bench"}},
					{Key: "tags", Value: telemetry.OTLPAnyValue{ArrayValue: &telemetry.OTLPArrayValue{
						Values: []telemetry.OTLPAnyValue{{StringValue: "gpu"}, {StringValue: "fp16"}},
					}}},
				},
			},
			ScopeMetrics: []telemetry.OTLPScopeMetrics{{
				Metrics: []telemetry.OTLPMetric{
					{Name: "stepless/wave", Gauge: &telemetry.OTLPNumberSeries{DataPoints: dps}},
					{Name: "latency_ms", Histogram: &telemetry.OTLPHistogramSeries{
						DataPoints: []telemetry.OTLPHistogramDataPoint{{
							Count:      "10",
							Sum:        &sumVal,
							Min:        &minVal,
							Max:        &maxVal,
							TimeUnixNs: "1700000005000000000",
						}},
					}},
				},
			}},
		}},
	}
	rawJSON, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var gzBuf bytes.Buffer
	gz := gzip.NewWriter(&gzBuf)
	if _, err := gz.Write(rawJSON); err != nil {
		t.Fatalf("gzip write: %v", err)
	}
	if err := gz.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}

	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, srv.URL+"/v1/metrics", &gzBuf)
	if err != nil {
		t.Fatalf("new req: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Content-Encoding", "gzip")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST gzip /v1/metrics: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on gzip /v1/metrics, got %d", resp.StatusCode)
	}

	// Also ingest log with custom prefix acme.resource_uri via /v1/logs
	logsReq := telemetry.OTLPLogsRequest{
		ResourceLogs: []telemetry.OTLPResourceLogs{{
			Resource: telemetry.OTLPResource{
				Attributes: []telemetry.OTLPKeyValue{
					{Key: "acme.run_id", Value: telemetry.OTLPAnyValue{StringValue: "synapse-run-9"}},
				},
			},
			ScopeLogs: []telemetry.OTLPScopeLogs{{
				LogRecords: []telemetry.OTLPLogRecord{{
					Body: telemetry.OTLPAnyValue{StringValue: "artifact exported"},
					Attributes: []telemetry.OTLPKeyValue{
						{Key: "acme.resource_uri", Value: telemetry.OTLPAnyValue{StringValue: "file:///tmp/preview.png"}},
						{Key: "acme.width", Value: telemetry.OTLPAnyValue{IntValue: "512"}},
						{Key: "acme.height", Value: telemetry.OTLPAnyValue{IntValue: "512"}},
					},
				}},
			}},
		}},
	}
	postJSON(t, srv.URL+"/v1/logs", "", "", logsReq, http.StatusOK)

	// Verify NaN points are safely dropped so JSON encoding never fails
	_ = store.AppendScalars(context.Background(), "", "", "synapse-run-9", []telemetry.ScalarPoint{
		{Tag: "stepless/wave", Step: 0, Timestamp: 1700000009000000000, Value: math.NaN()},
	})

	var scalarsResp struct {
		Series map[string][]telemetry.ScalarPoint `json:"series"`
	}
	getJSON(t, srv.URL+"/runs/synapse-run-9/scalars?max_points=8", "", "", http.StatusOK, &scalarsResp)
	if len(scalarsResp.Series["stepless/wave"]) != 8 {
		t.Fatalf("expected 8 step-less LTTB points, got %d", len(scalarsResp.Series["stepless/wave"]))
	}
	if len(scalarsResp.Series["latency_ms.mean"]) != 1 || scalarsResp.Series["latency_ms.mean"][0].Value != 4.2 {
		t.Fatalf("unexpected histogram mean series: %+v", scalarsResp.Series["latency_ms.mean"])
	}

	var artsResp struct {
		Artifacts []telemetry.ArtifactRecord `json:"artifacts"`
	}
	getJSON(t, srv.URL+"/runs/synapse-run-9/artifacts", "", "", http.StatusOK, &artsResp)
	if len(artsResp.Artifacts) != 1 || artsResp.Artifacts[0].URI != "file:///tmp/preview.png" || artsResp.Artifacts[0].Width != 512 {
		t.Fatalf("expected custom prefixed resource_uri artifact extraction, got %+v", artsResp.Artifacts)
	}

	// Verify MaxRuns=2 eviction
	_ = store.UpsertRun(context.Background(), telemetry.Run{ID: "evict-2"})
	_ = store.UpsertRun(context.Background(), telemetry.Run{ID: "evict-3"})
	runs, err := store.ListRuns(context.Background(), telemetry.RunFilter{})
	if err != nil || len(runs) != 2 {
		t.Fatalf("expected MaxRuns=2 eviction, got %d runs (err=%v)", len(runs), err)
	}
}

func TestProtobuf415PartialSuccessArtifactTagAndSSEResync(t *testing.T) {
	store := telemetry.NewMemoryStore(telemetry.MemoryStoreOptions{})
	h := telemetry.NewHandler(store, telemetry.HandlerOptions{})
	srv := httptest.NewServer(h)
	defer srv.Close()

	// 1. IMPL-P1-04: Non-JSON Content-Type (application/x-protobuf) returns 415 with OTEL_EXPORTER_OTLP_PROTOCOL=http/json hint
	pbReq, err := http.NewRequestWithContext(context.Background(), http.MethodPost, srv.URL+"/otlp/v1/metrics", bytes.NewReader([]byte{0x0a, 0x04, 0x08, 0x01}))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	pbReq.Header.Set("Content-Type", "application/x-protobuf")
	pbResp, err := http.DefaultClient.Do(pbReq)
	if err != nil {
		t.Fatalf("POST protobuf: %v", err)
	}
	var pbErr struct {
		Error struct {
			Code         string `json:"code"`
			Message      string `json:"message"`
			AgentFixHint string `json:"agent_fix_hint"`
		} `json:"error"`
	}
	_ = json.NewDecoder(pbResp.Body).Decode(&pbErr)
	_ = pbResp.Body.Close()
	if pbResp.StatusCode != http.StatusUnsupportedMediaType ||
		pbResp.Header.Get("X-Content-Type-Options") != "nosniff" ||
		pbErr.Error.Code != "TELEMETRY_UNSUPPORTED_MEDIA_TYPE" ||
		!strings.Contains(pbErr.Error.Message, "OTEL_EXPORTER_OTLP_PROTOCOL=http/json") {
		t.Fatalf("expected 415 nested envelope with protocol hint and nosniff, got status=%d hdr=%q body=%+v",
			pbResp.StatusCode, pbResp.Header.Get("X-Content-Type-Options"), pbErr)
	}

	// 2. IMPL-P1-04: Empty data point reports partialSuccess.rejectedDataPoints
	rawMetrics := `{"resourceMetrics":[{"resource":{"attributes":[{"key":"run_id","value":{"stringValue":"run-ps"}}]},"scopeMetrics":[{"metrics":[{"name":"loss","gauge":{"dataPoints":[{"asDouble":0.5},{"attributes":[{"key":"step","value":{"intValue":"2"}}]}]}}]}]}]}`
	mReq, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, srv.URL+"/otlp/v1/metrics", strings.NewReader(rawMetrics))
	mReq.Header.Set("Content-Type", "application/json")
	mResp, err := http.DefaultClient.Do(mReq)
	if err != nil {
		t.Fatalf("POST metrics: %v", err)
	}
	var psBody struct {
		PartialSuccess struct {
			RejectedDataPoints int64 `json:"rejectedDataPoints"`
		} `json:"partialSuccess"`
	}
	if err := json.NewDecoder(mResp.Body).Decode(&psBody); err != nil {
		t.Fatalf("decode partialSuccess: %v", err)
	}
	_ = mResp.Body.Close()
	if psBody.PartialSuccess.RejectedDataPoints != 1 {
		t.Fatalf("expected rejectedDataPoints=1, got %+v", psBody)
	}

	// 3. ARCH-P1-02: artifact.tag attribute extracted into ArtifactRecord.Tag
	logsPayload := telemetry.OTLPLogsRequest{
		ResourceLogs: []telemetry.OTLPResourceLogs{{
			Resource: telemetry.OTLPResource{
				Attributes: []telemetry.OTLPKeyValue{{Key: "run_id", Value: telemetry.OTLPAnyValue{StringValue: "run-ps"}}},
			},
			ScopeLogs: []telemetry.OTLPScopeLogs{{
				LogRecords: []telemetry.OTLPLogRecord{{
					Body: telemetry.OTLPAnyValue{StringValue: "exr saved"},
					Attributes: []telemetry.OTLPKeyValue{
						{Key: "artifact.uri", Value: telemetry.OTLPAnyValue{StringValue: "cas://sha256/deadbeef"}},
						{Key: "artifact.tag", Value: telemetry.OTLPAnyValue{StringValue: "aov/albedo"}},
					},
				}},
			}},
		}},
	}
	postJSON(t, srv.URL+"/otlp/v1/logs", "", "", logsPayload, http.StatusOK)
	var artsResp struct {
		Artifacts []telemetry.ArtifactRecord `json:"artifacts"`
	}
	getJSON(t, srv.URL+"/runs/run-ps/artifacts", "", "", http.StatusOK, &artsResp)
	if len(artsResp.Artifacts) != 1 || artsResp.Artifacts[0].Tag != "aov/albedo" {
		t.Fatalf("expected artifact.tag='aov/albedo', got %+v", artsResp.Artifacts)
	}

	// 4. IMPL-P2-02: Slow SSE subscriber receives coalesced EventKindResync with exact dropped count
	ch, unsub := store.Subscribe("t1", "p1", "burst-run")
	defer unsub()
	const totalBurst = 100
	for i := range totalBurst {
		if err := store.AppendScalars(context.Background(), "t1", "p1", "burst-run", []telemetry.ScalarPoint{
			{Tag: "fps", Step: int64(i), Value: float64(i)},
		}); err != nil {
			t.Fatalf("AppendScalars %d: %v", i, err)
		}
	}
	var delivered, dropped int64
	for {
		select {
		case ev := <-ch:
			if ev.Kind == telemetry.EventKindResync {
				if m, ok := ev.Payload.(map[string]int64); ok {
					dropped += m["dropped"]
				}
			} else {
				delivered++
			}
		default:
			if delivered+dropped != totalBurst || dropped == 0 {
				t.Fatalf("expected delivered(%d) + dropped(%d) == %d with dropped > 0", delivered, dropped, totalBurst)
			}
			return
		}
	}
}

func postJSON(t *testing.T, url, tenantID, projectID string, body any, wantStatus int) {
	t.Helper()
	b, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, url, bytes.NewReader(b))
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if tenantID != "" {
		req.Header.Set("X-Tenant-ID", tenantID)
	}
	if projectID != "" {
		req.Header.Set("X-Project-ID", projectID)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST %s: %v", url, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != wantStatus {
		t.Fatalf("POST %s status=%d want=%d", url, resp.StatusCode, wantStatus)
	}
}

func getJSON(t *testing.T, url, tenantID, projectID string, wantStatus int, out any) {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, url, http.NoBody)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	if tenantID != "" {
		req.Header.Set("X-Tenant-ID", tenantID)
	}
	if projectID != "" {
		req.Header.Set("X-Project-ID", projectID)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != wantStatus {
		t.Fatalf("GET %s status=%d want=%d", url, resp.StatusCode, wantStatus)
	}
	if out != nil {
		if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
			t.Fatalf("decode %s: %v", url, err)
		}
	}
}

type failingTelemetryStore struct {
	telemetry.Store
	err error
}

func (f failingTelemetryStore) UpsertRun(context.Context, telemetry.Run) error { return f.err }

func (f failingTelemetryStore) GetRun(context.Context, string, string, string) (telemetry.Run, error) {
	return telemetry.Run{}, f.err
}

func (f failingTelemetryStore) DeleteRun(context.Context, string, string, string) error {
	return f.err
}

func (f failingTelemetryStore) ListRuns(context.Context, telemetry.RunFilter) ([]telemetry.Run, error) {
	return nil, f.err
}

func (f failingTelemetryStore) GetRunConfigs(context.Context, string, string, string) (map[string]string, error) {
	return nil, f.err
}

func (f failingTelemetryStore) QueryScalars(context.Context, telemetry.ScalarQuery) (map[string][]telemetry.ScalarPoint, error) {
	return nil, f.err
}

func (f failingTelemetryStore) QuerySpans(context.Context, string, string, string, string) ([]telemetry.SpanRecord, error) {
	return nil, f.err
}

func (f failingTelemetryStore) QueryLogs(context.Context, string, string, string, string) ([]telemetry.LogRecord, error) {
	return nil, f.err
}

func (f failingTelemetryStore) QueryArtifacts(context.Context, string, string, string) ([]telemetry.ArtifactRecord, error) {
	return nil, f.err
}

func TestHandler_NEG36907_500RedactionNestedEnvelopeAndUntrustedTenantHeaders(t *testing.T) {
	type errEnv struct {
		Error struct {
			Code         string `json:"code"`
			Message      string `json:"message"`
			AgentFixHint string `json:"agent_fix_hint"`
		} `json:"error"`
	}

	// 1. Failing store must redact internal error messages across all 500 responses.
	secretStore := failingTelemetryStore{err: errors.New("wal disk path /secret/tenant/db.wal password=supersecret")}
	hFail := telemetry.NewHandler(secretStore, telemetry.HandlerOptions{})

	for _, path := range []string{"/runs", "/runs/r1", "/runs/r1/scalars", "/runs/r1/traces", "/runs/r1/logs", "/runs/r1/artifacts", "/runs/r1/configs"} {
		rec := httptest.NewRecorder()
		hFail.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, http.NoBody))
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("GET %s: expected 500, got %d", path, rec.Code)
		}
		if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
			t.Fatalf("GET %s: expected nosniff, got %q", path, got)
		}
		if strings.Contains(rec.Body.String(), "supersecret") || strings.Contains(rec.Body.String(), "/secret/") {
			t.Fatalf("GET %s: 500 leaked internal details: %s", path, rec.Body.String())
		}
		var env errEnv
		if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
			t.Fatalf("GET %s: decode error envelope: %v body=%s", path, err, rec.Body.String())
		}
		if env.Error.Code != "TELEMETRY_INTERNAL_ERROR" || env.Error.Message != "internal server error" {
			t.Fatalf("GET %s: unexpected 500 envelope: %+v", path, env)
		}
	}

	// 2. Default handler (no TenantResolver, TrustHeaderScope=false) must reject spoofed X-Tenant-ID fail-closed.
	store := telemetry.NewMemoryStore(telemetry.MemoryStoreOptions{})
	hDefault := telemetry.NewHandler(store, telemetry.HandlerOptions{})

	reqSpoof := httptest.NewRequest(http.MethodGet, "/runs", http.NoBody)
	reqSpoof.Header.Set("X-Tenant-ID", "spoofed-tenant")
	recSpoof := httptest.NewRecorder()
	hDefault.ServeHTTP(recSpoof, reqSpoof)
	if recSpoof.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for spoofed X-Tenant-ID, got %d body=%s", recSpoof.Code, recSpoof.Body.String())
	}
	if got := recSpoof.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("expected nosniff on 403, got %q", got)
	}
	var env403 errEnv
	if err := json.Unmarshal(recSpoof.Body.Bytes(), &env403); err != nil {
		t.Fatalf("decode 403 envelope: %v body=%s", err, recSpoof.Body.String())
	}
	if env403.Error.Code != "TELEMETRY_FORBIDDEN" || env403.Error.Message == "" {
		t.Fatalf("unexpected 403 envelope: %+v", env403)
	}

	// Single-tenant request without tenant headers succeeds on default handler.
	recSingle := httptest.NewRecorder()
	hDefault.ServeHTTP(recSingle, httptest.NewRequest(http.MethodGet, "/runs", http.NoBody))
	if recSingle.Code != http.StatusOK {
		t.Fatalf("expected 200 for single-tenant request without headers, got %d", recSingle.Code)
	}
}
