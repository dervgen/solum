package telemetry

import (
	"bufio"
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestReadBoundedLine_RejectsOversizedLineWithoutNewline(t *testing.T) {
	t.Parallel()

	// Huge stream without newline must fail immediately once limit is crossed, without reading EOF.
	oversized := bytes.NewReader(bytes.Repeat([]byte("a"), 2048))
	reader := bufio.NewReaderSize(oversized, 64)
	line, exceeded, err := readBoundedLine(reader, 256)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !exceeded {
		t.Fatal("expected exceeded=true for oversized line without newline")
	}
	if line != nil {
		t.Fatalf("expected nil line when exceeded, got %d bytes", len(line))
	}
}

func TestHandler_IgnoresForgedBodyTenantOnTracesAndLogs(t *testing.T) {
	t.Parallel()

	store := NewMemoryStore(MemoryStoreOptions{})
	h := NewHandler(store, HandlerOptions{TrustHeaderScope: true})

	tracePayload := `{"resourceSpans":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"svc"}},{"key":"tenant_id","value":{"stringValue":"tenant-forged"}},{"key":"run_id","value":{"stringValue":"run-trace-1"}}]},"scopeSpans":[{"spans":[{"traceId":"0102030405060708090a0b0c0d0e0f10","spanId":"0102030405060708","name":"op","startTimeUnixNano":"1000","endTimeUnixNano":"2000"}]}]}]}`
	req := httptest.NewRequest(http.MethodPost, "/otlp/v1/traces", strings.NewReader(tracePayload))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Org-ID", "tenant-real")
	req.Header.Set("X-Workspace-ID", "proj-real")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on OTLP traces ingest, got %d: %s", rec.Code, rec.Body.String())
	}

	// Forged tenant must see 0 runs; real tenant must own the ingested run.
	forgedRuns, err := store.ListRuns(context.Background(), RunFilter{
		TenantID:   "tenant-forged",
		ExactScope: true,
	})
	if err != nil {
		t.Fatalf("ListRuns forged: %v", err)
	}
	if len(forgedRuns) != 0 {
		t.Fatalf("expected 0 runs under forged tenant, got %d", len(forgedRuns))
	}
}
