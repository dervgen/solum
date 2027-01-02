package telemetry

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

type countingBody struct {
	remaining int64
	readBytes atomic.Int64
	closed    atomic.Bool
}

func (c *countingBody) Read(p []byte) (int, error) {
	if c.remaining <= 0 {
		return 0, io.EOF
	}
	n := len(p)
	if int64(n) > c.remaining {
		n = int(c.remaining)
	}
	for i := range n {
		p[i] = 'a'
	}
	c.remaining -= int64(n)
	c.readBytes.Add(int64(n))
	return n, nil
}

func (c *countingBody) Close() error {
	c.closed.Store(true)
	return nil
}

func TestDecodeJSONBody_OversizedDoesNotDrainUnbounded(t *testing.T) {
	store := NewMemoryStore(MemoryStoreOptions{})
	mux := NewHandler(store, HandlerOptions{MaxBodyBytes: 1024})

	const totalPayload = 2 * 1024 * 1024 // 2 MiB >> 1024 B limit
	body := &countingBody{remaining: totalPayload}
	req := httptest.NewRequest(http.MethodPost, "/v1/metrics", body)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusRequestEntityTooLarge)
	}
	if !body.closed.Load() {
		t.Fatal("expected request body to be closed")
	}
	if got := body.readBytes.Load(); got > 4096 {
		t.Fatalf("read %d bytes past 1024 byte limit (unbounded body drain DoS regression)", got)
	}
}

func TestResolveScope_CanonicalOrgAndWorkspaceHeaders(t *testing.T) {
	store := NewMemoryStore(MemoryStoreOptions{})

	// Default fail-closed mode must reject canonical X-Org-ID and X-Workspace-ID.
	failClosedMux := NewHandler(store, HandlerOptions{})
	for _, hdrName := range []string{"X-Org-ID", "X-Workspace-ID", "X-Tenant-ID", "X-Project-ID"} {
		req := httptest.NewRequest(http.MethodGet, "/runs", http.NoBody)
		req.Header.Set(hdrName, "org-untrusted")
		rec := httptest.NewRecorder()
		failClosedMux.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("header %s in fail-closed mode: status = %d, want %d", hdrName, rec.Code, http.StatusForbidden)
		}
	}

	// TrustHeaderScope mode must honor X-Org-ID / X-Workspace-ID.
	trustedMux := NewHandler(store, HandlerOptions{TrustHeaderScope: true})
	ingestBody := `{"resourceMetrics":[{"resource":{"attributes":[{"key":"dervgen.run_id","value":{"stringValue":"run-org-1"}}]},"scopeMetrics":[{"metrics":[{"name":"cpu","gauge":{"dataPoints":[{"asDouble":1.0,"timeUnixNano":"1000"}]}}]}]}]}`
	postReq := httptest.NewRequest(http.MethodPost, "/v1/metrics", strings.NewReader(ingestBody))
	postReq.Header.Set("Content-Type", "application/json")
	postReq.Header.Set("X-Org-ID", "org-alpha")
	postReq.Header.Set("X-Workspace-ID", "ws-1")
	postRec := httptest.NewRecorder()
	trustedMux.ServeHTTP(postRec, postReq)
	if postRec.Code != http.StatusOK {
		t.Fatalf("trusted ingest status = %d, want 200: %s", postRec.Code, postRec.Body.String())
	}

	// Querying with a different X-Org-ID must not see org-alpha's run.
	otherReq := httptest.NewRequest(http.MethodGet, "/runs", http.NoBody)
	otherReq.Header.Set("X-Org-ID", "org-beta")
	otherReq.Header.Set("X-Workspace-ID", "ws-1")
	otherRec := httptest.NewRecorder()
	trustedMux.ServeHTTP(otherRec, otherReq)
	if otherRec.Code != http.StatusOK {
		t.Fatalf("query status = %d, want 200", otherRec.Code)
	}
	if strings.Contains(otherRec.Body.String(), "run-org-1") {
		t.Fatalf("cross-org isolation breach: org-beta saw org-alpha run: %s", otherRec.Body.String())
	}
}
