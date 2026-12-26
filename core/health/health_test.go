package health

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHealthHandlerHTTP(t *testing.T) {
	h := NewHandler()
	h.AddChecker("db", CheckerFunc(func(_ context.Context) Check {
		return Check{Status: StatusUp}
	}))
	h.AddChecker("cache", CheckerFunc(func(_ context.Context) Check {
		return Check{Status: Status("degraded"), Message: "optional cache unavailable"}
	}))

	mux := http.NewServeMux()
	h.MountHTTP(mux)

	for _, path := range []string{"/health", "/healthz", "/ready", "/readyz"} {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, http.NoBody))
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: expected 200 (degraded optional checker stays ready), got %d", path, rec.Code)
		}
	}

	h.AddChecker("panic-dep", CheckerFunc(func(_ context.Context) Check {
		panic("boom")
	}))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", http.NoBody))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 on panicking checker, got %d", rec.Code)
	}
	var resp Response
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if resp.Status != StatusDown || len(resp.Checks) != 3 {
		t.Fatalf("unexpected response: %+v", resp)
	}
}
