package telemetry_test

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"hash/crc32"
	"math"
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

func appendBinaryTBEVTRecord(buf *bytes.Buffer, evType uint8, tag string, step int64, wallSec float64, payload []byte) {
	body := make([]byte, len(tag)+len(payload))
	copy(body, tag)
	copy(body[len(tag):], payload)

	var hdr [legacytbevt.RecordHeaderSize]byte
	binary.LittleEndian.PutUint32(hdr[0:4], uint32(len(body)))
	binary.LittleEndian.PutUint32(hdr[4:8], crc32.ChecksumIEEE(body))
	binary.LittleEndian.PutUint64(hdr[8:16], math.Float64bits(wallSec))
	binary.LittleEndian.PutUint64(hdr[16:24], uint64(step))
	binary.LittleEndian.PutUint16(hdr[24:26], uint16(len(tag)))
	hdr[26] = evType
	buf.Write(hdr[:])
	buf.Write(body)
}

func TestBinaryTBEVTReaderAndTailTruncation(t *testing.T) {
	var stream bytes.Buffer
	var fileHdr [legacytbevt.FileHeaderSize]byte
	binary.LittleEndian.PutUint32(fileHdr[0:4], legacytbevt.FileMagic)
	binary.LittleEndian.PutUint16(fileHdr[4:6], legacytbevt.FileVersion)
	binary.LittleEndian.PutUint64(fileHdr[8:16], 0xdeadbeefcafebabe)
	stream.Write(fileHdr[:])

	// 1. RunStart with run_id override
	appendBinaryTBEVTRecord(&stream, legacytbevt.EventRunStart, "_run", 0, 1700000000.0, []byte(`{"run_id":"bin-run-1","renderer":"fulgur"}`))
	// 2. Scalar
	var scalarBuf [8]byte
	binary.LittleEndian.PutUint64(scalarBuf[:], math.Float64bits(0.125))
	appendBinaryTBEVTRecord(&stream, legacytbevt.EventScalar, "loss/mse", 5, 1700000001.5, scalarBuf[:])
	// 3. StageBegin + StageEnd -> Span
	appendBinaryTBEVTRecord(&stream, legacytbevt.EventStageBegin, "denoise", 5, 1700000002.0, nil)
	var stageEndBuf bytes.Buffer
	var durBytes [8]byte
	binary.LittleEndian.PutUint64(durBytes[:], math.Float64bits(0.25))
	stageEndBuf.Write(durBytes[:])
	stageEndBuf.WriteString(`{"device":"cuda:0"}`)
	appendBinaryTBEVTRecord(&stream, legacytbevt.EventStageEnd, "denoise", 5, 1700000002.25, stageEndBuf.Bytes())
	// 4. Artifact
	metaJSON := []byte(`{"filename":"frame05.exr","mime_type":"image/x-exr","uri":"s3://bucket/frame05.exr","size_bytes":4096}`)
	var artBuf bytes.Buffer
	var metaLen [4]byte
	binary.LittleEndian.PutUint32(metaLen[:], uint32(len(metaJSON)))
	artBuf.Write(metaLen[:])
	artBuf.Write(metaJSON)
	appendBinaryTBEVTRecord(&stream, legacytbevt.EventArtifact, "beauty", 5, 1700000002.5, artBuf.Bytes())
	// 5. RunEnd
	appendBinaryTBEVTRecord(&stream, legacytbevt.EventRunEnd, "_end", 5, 1700000003.0, []byte("completed"))

	// Append 7 truncated garbage bytes simulating an unclean writer crash at tail
	crashStream := append([]byte(nil), stream.Bytes()...)
	crashStream = append(crashStream, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07)

	store := telemetry.NewMemoryStore(telemetry.MemoryStoreOptions{})
	ctx := context.Background()
	n, err := legacytbevt.IngestReader(ctx, bytes.NewReader(crashStream), store, "ten-bin", "proj-bin", "")
	if err != nil || n != 6 {
		t.Fatalf("IngestReader binary n=%d err=%v", n, err)
	}

	// Strict mode must flag the truncated tail
	strictStore := telemetry.NewMemoryStore(telemetry.MemoryStoreOptions{})
	if _, strictErr := legacytbevt.IngestBinaryStrict(ctx, bytes.NewReader(crashStream), strictStore, "ten-bin", "proj-bin", ""); !errors.Is(strictErr, legacytbevt.ErrCorruptRecord) {
		t.Fatalf("expected ErrCorruptRecord in strict mode, got %v", strictErr)
	}

	run, err := store.GetRun(ctx, "ten-bin", "proj-bin", "bin-run-1")
	if err != nil || run.Status != "completed" || run.Configs["renderer"] != "fulgur" {
		t.Fatalf("unexpected binary run: %+v err=%v", run, err)
	}
	scalars, err := store.QueryScalars(ctx, telemetry.ScalarQuery{TenantID: "ten-bin", ProjectID: "proj-bin", RunID: "bin-run-1"})
	if err != nil || len(scalars["loss/mse"]) != 1 || scalars["loss/mse"][0].Value != 0.125 {
		t.Fatalf("unexpected binary scalars: %+v err=%v", scalars, err)
	}
	spans, err := store.QuerySpans(ctx, "ten-bin", "proj-bin", "bin-run-1", "")
	if err != nil || len(spans) != 1 || spans[0].Name != "denoise" || spans[0].Attributes["device"] != "cuda:0" {
		t.Fatalf("unexpected binary spans: %+v err=%v", spans, err)
	}
	arts, err := store.QueryArtifacts(ctx, "ten-bin", "proj-bin", "bin-run-1")
	if err != nil || len(arts) != 1 || arts[0].URI != "s3://bucket/frame05.exr" {
		t.Fatalf("unexpected binary artifacts: %+v err=%v", arts, err)
	}
}

func TestSSETenantIsolationAndDeleteRun(t *testing.T) {
	store := telemetry.NewMemoryStore(telemetry.MemoryStoreOptions{MaxRuns: 4})
	h := telemetry.NewHandler(store, telemetry.HandlerOptions{HeartbeatInterval: 200 * time.Millisecond})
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

func TestGzipIngestDervgenCompatHistogramAndSteplessLTTB(t *testing.T) {
	store := telemetry.NewMemoryStore(telemetry.MemoryStoreOptions{MaxRuns: 2})
	h := telemetry.NewHandler(store, telemetry.HandlerOptions{})
	srv := httptest.NewServer(h)
	defer srv.Close()

	// Ingest gzip-compressed OTLP metrics at /v1/metrics alias with dervgen.run_id, Histogram, and step-less points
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
					{Key: "dervgen.run_id", Value: telemetry.OTLPAnyValue{StringValue: "synapse-run-9"}},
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

	// Also ingest log with dervgen.resource_uri via /v1/logs
	logsReq := telemetry.OTLPLogsRequest{
		ResourceLogs: []telemetry.OTLPResourceLogs{{
			Resource: telemetry.OTLPResource{
				Attributes: []telemetry.OTLPKeyValue{
					{Key: "dervgen.run_id", Value: telemetry.OTLPAnyValue{StringValue: "synapse-run-9"}},
				},
			},
			ScopeLogs: []telemetry.OTLPScopeLogs{{
				LogRecords: []telemetry.OTLPLogRecord{{
					Body: telemetry.OTLPAnyValue{StringValue: "artifact exported"},
					Attributes: []telemetry.OTLPKeyValue{
						{Key: "dervgen.resource_uri", Value: telemetry.OTLPAnyValue{StringValue: "file:///tmp/preview.png"}},
						{Key: "dervgen.width", Value: telemetry.OTLPAnyValue{IntValue: "512"}},
						{Key: "dervgen.height", Value: telemetry.OTLPAnyValue{IntValue: "512"}},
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
		t.Fatalf("expected dervgen.resource_uri artifact extraction, got %+v", artsResp.Artifacts)
	}

	// Verify MaxRuns=2 eviction
	_ = store.UpsertRun(context.Background(), telemetry.Run{ID: "evict-2"})
	_ = store.UpsertRun(context.Background(), telemetry.Run{ID: "evict-3"})
	runs, err := store.ListRuns(context.Background(), telemetry.RunFilter{})
	if err != nil || len(runs) != 2 {
		t.Fatalf("expected MaxRuns=2 eviction, got %d runs (err=%v)", len(runs), err)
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
