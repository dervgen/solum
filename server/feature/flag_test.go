package feature

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestEvaluatorAndRequireFlagHTTP(t *testing.T) {
	store := NewMemoryStore()
	store.Set("beta", Flag{Enabled: true, Percentage: 100})
	eval := NewEvaluator(store)

	h := RequireFlagHTTP(eval, "beta", nil, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/beta", http.NoBody))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}

	hOff := RequireFlagHTTP(eval, "missing", nil, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	recOff := httptest.NewRecorder()
	hOff.ServeHTTP(recOff, httptest.NewRequest(http.MethodGet, "/missing", http.NoBody))
	if recOff.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", recOff.Code)
	}
}
