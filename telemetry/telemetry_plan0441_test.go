package telemetry

import (
	"bytes"
	"context"
	"encoding/json"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestHTTPListRunsDoesNotLeakAcrossTenantsOnEmptyHeaders(t *testing.T) {
	t.Parallel()

	store := NewMemoryStore(MemoryStoreOptions{})
	ctx := context.Background()
	if err := store.UpsertRun(ctx, Run{ID: "run-a", TenantID: "org-a", ProjectID: "proj-a"}); err != nil {
		t.Fatalf("upsert org-a: %v", err)
	}
	if err := store.UpsertRun(ctx, Run{ID: "run-b", TenantID: "org-b", ProjectID: "proj-b"}); err != nil {
		t.Fatalf("upsert org-b: %v", err)
	}

	h := NewHandler(store, HandlerOptions{TrustHeaderScope: true})
	req := httptest.NewRequest(http.MethodGet, "/runs", http.NoBody)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	var resp struct {
		Runs []Run `json:"runs"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(resp.Runs) != 0 {
		t.Fatalf("expected 0 runs for empty tenant scope, got %d (cross-tenant leak!)", len(resp.Runs))
	}
}

func TestHTTPIngestIgnoresUntrustedBodyTenantSpoofing(t *testing.T) {
	t.Parallel()

	store := NewMemoryStore(MemoryStoreOptions{})
	h := NewHandler(store, HandlerOptions{})

	payload := `{"resourceMetrics":[{"resource":{"attributes":[{"key":"tenant_id","value":{"stringValue":"victim-org"}},{"key":"project_id","value":{"stringValue":"victim-proj"}},{"key":"run_id","value":{"stringValue":"spoofed"}}]},"scopeMetrics":[]}]}`
	req := httptest.NewRequest(http.MethodPost, "/otlp/v1/metrics", bytes.NewBufferString(payload))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rec.Code, rec.Body.String())
	}

	if _, err := store.GetRun(context.Background(), "victim-org", "victim-proj", "spoofed"); err == nil {
		t.Fatal("expected HTTP ingest to ignore untrusted OTLP body tenant_id/project_id")
	}
	if _, err := store.GetRun(context.Background(), "", "", "spoofed"); err != nil {
		t.Fatalf("expected run to land in empty single-tenant scope, got %v", err)
	}
}

func TestRunScopeKeyPreventsNulCollision(t *testing.T) {
	t.Parallel()

	if runScopeKey("a", "b\x00c", "d") == runScopeKey("a", "b", "c\x00d") {
		t.Fatal("runScopeKey collided on embedded NUL byte")
	}
}

func TestDownsampleLTTBSmallThresholds(t *testing.T) {
	t.Parallel()

	pts := []ScalarPoint{
		{Step: 0, Value: 1},
		{Step: 1, Value: 2},
		{Step: 2, Value: 3},
		{Step: 3, Value: 4},
	}
	if got := DownsampleLTTB(pts, 1); len(got) != 1 || got[0].Step != 0 {
		t.Fatalf("threshold=1 got %+v", got)
	}
	if got := DownsampleLTTB(pts, 2); len(got) != 2 || got[0].Step != 0 || got[1].Step != 3 {
		t.Fatalf("threshold=2 got %+v", got)
	}
}

func TestJSONLStoreWALCompactionChunkingAndCRLFAndNaN(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	walPath := filepath.Join(dir, "telemetry.jsonl")
	st, err := NewJSONLStore(JSONLStoreOptions{
		Path:   walPath,
		Memory: MemoryStoreOptions{MaxScalarsPerSeries: 3000},
	})
	if err != nil {
		t.Fatalf("NewJSONLStore: %v", err)
	}
	ctx := context.Background()
	pts := make([]ScalarPoint, 2500)
	for i := range pts {
		pts[i] = ScalarPoint{Tag: "loss", Step: int64(i), Timestamp: int64(i + 1), Value: float64(i) * 0.1}
	}
	pts = append(pts, ScalarPoint{Tag: "loss", Step: 9999, Value: math.NaN()})
	if err := st.AppendScalars(ctx, "t1", "p1", "r1", pts); err != nil {
		t.Fatalf("AppendScalars: %v", err)
	}
	if err := st.Compact(); err != nil {
		t.Fatalf("Compact: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Inject CRLF + torn trailing line to verify exact raw byte offset truncation.
	raw, err := os.ReadFile(walPath)
	if err != nil {
		t.Fatalf("read wal: %v", err)
	}
	crlf := bytes.ReplaceAll(raw, []byte("\n"), []byte("\r\n"))
	crlf = append(crlf, []byte(`{"op":"scalars","torn":`)...)
	if err := os.WriteFile(walPath, crlf, 0o600); err != nil {
		t.Fatalf("write crlf wal: %v", err)
	}

	reopened, err := NewJSONLStore(JSONLStoreOptions{
		Path:   walPath,
		Memory: MemoryStoreOptions{MaxScalarsPerSeries: 3000},
	})
	if err != nil {
		t.Fatalf("reopen JSONLStore after CRLF+torn tail: %v", err)
	}
	defer func() { _ = reopened.Close() }()
	got, err := reopened.QueryScalars(ctx, ScalarQuery{TenantID: "t1", ProjectID: "p1", RunID: "r1", MaxPoints: 3000})
	if err != nil {
		t.Fatalf("QueryScalars: %v", err)
	}
	if len(got["loss"]) != 2500 {
		t.Fatalf("expected 2500 finite scalars restored, got %d", len(got["loss"]))
	}
}

func BenchmarkDownsampleLTTB10kTo200(b *testing.B) {
	pts := make([]ScalarPoint, 10000)
	for i := range pts {
		pts[i] = ScalarPoint{Step: int64(i), Timestamp: int64(i * 1000), Value: math.Sin(float64(i) * 0.01)}
	}
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		out := DownsampleLTTB(pts, 200)
		if len(out) != 200 {
			b.Fatalf("unexpected len %d", len(out))
		}
	}
}
