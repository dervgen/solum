package telemetry_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/dervgen/solum/telemetry"
	"github.com/dervgen/solum/telemetry/legacytbevt"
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

func TestLegacyTBEVTReader(t *testing.T) {
	store := telemetry.NewMemoryStore(telemetry.MemoryStoreOptions{})
	ndjson := strings.Join([]string{
		`{"type":"config","run_id":"legacy-1","configs":{"engine":"renderer"}}`,
		`{"type":"scalar","run_id":"legacy-1","tag":"loss","step":10,"value":0.42}`,
		`{"type":"artifact","run_id":"legacy-1","tag":"preview","uri":"file:///tmp/out.exr","width":640,"height":480}`,
	}, "\n")

	n, err := legacytbevt.IngestReader(context.Background(), strings.NewReader(ndjson), store, "t1", "p1", "")
	if err != nil || n != 3 {
		t.Fatalf("IngestReader n=%d err=%v", n, err)
	}
	scalars, err := store.QueryScalars(context.Background(), telemetry.ScalarQuery{
		TenantID: "t1", ProjectID: "p1", RunID: "legacy-1",
	})
	if err != nil || len(scalars["loss"]) != 1 || scalars["loss"][0].Value != 0.42 {
		t.Fatalf("unexpected legacy scalars: %+v err=%v", scalars, err)
	}
	arts, err := store.QueryArtifacts(context.Background(), "t1", "p1", "legacy-1")
	if err != nil || len(arts) != 1 || arts[0].URI != "file:///tmp/out.exr" {
		t.Fatalf("unexpected legacy artifacts: %+v err=%v", arts, err)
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
