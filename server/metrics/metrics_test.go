package metrics

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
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

func TestNewRecorder_IsolatedRegistry(t *testing.T) {
	reg := prometheus.NewRegistry()
	rec, err := NewRecorder(reg)
	if err != nil {
		t.Fatalf("NewRecorder: %v", err)
	}
	h := rec.MiddlewareHTTP("isolated-svc", func(_ *http.Request) string { return "/healthz" },
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/healthz", http.NoBody))
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}

	scrape := httptest.NewRecorder()
	rec.Handler().ServeHTTP(scrape, httptest.NewRequest(http.MethodGet, "/metrics", http.NoBody))
	if scrape.Code != http.StatusOK {
		t.Fatalf("expected 200 on isolated /metrics, got %d", scrape.Code)
	}
	if !strings.Contains(scrape.Body.String(), `service="isolated-svc"`) {
		t.Fatalf("expected isolated-svc metric in scrape output:\n%s", scrape.Body.String())
	}
}
