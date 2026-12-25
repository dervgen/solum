package metrics

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestMiddlewareHTTPAndHandler(t *testing.T) {
	h := MiddlewareHTTP("solum-test", func(_ *http.Request) string { return "/ping" },
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusAccepted)
		}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/ping", http.NoBody))
	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202, got %d", rec.Code)
	}

	scrape := httptest.NewRecorder()
	Handler().ServeHTTP(scrape, httptest.NewRequest(http.MethodGet, "/metrics", http.NoBody))
	if scrape.Code != http.StatusOK {
		t.Fatalf("expected 200 on /metrics, got %d", scrape.Code)
	}
}
