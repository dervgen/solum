package httpmw

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRequestIDAndSecurityHeadersAndBodyLimit(t *testing.T) {
	var seenID string
	h := RequestIDHTTP(SecurityHeadersHTTP(
		MaxBodyBytesHTTP(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			seenID = RequestIDFromContext(r.Context())
			w.WriteHeader(http.StatusOK)
		}), 16, nil),
		SecurityHeadersOptions{ContentSecurityPolicy: "default-src 'none'"},
	))

	req := httptest.NewRequest(http.MethodPost, "/api", strings.NewReader("ok"))
	req.Header.Set(RequestIDHeader, "req-123_abc")
	req.Header.Set("X-Forwarded-Proto", "https")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	if seenID != "req-123_abc" || rec.Header().Get(RequestIDHeader) != "req-123_abc" {
		t.Fatalf("unexpected request id: ctx=%q hdr=%q", seenID, rec.Header().Get(RequestIDHeader))
	}
	if rec.Header().Get("X-Frame-Options") != "DENY" || rec.Header().Get("Strict-Transport-Security") == "" {
		t.Fatalf("missing security headers: %+v", rec.Header())
	}

	// Oversized request body must return 413
	bigReq := httptest.NewRequest(http.MethodPost, "/api", strings.NewReader("01234567890123456789"))
	bigRec := httptest.NewRecorder()
	h.ServeHTTP(bigRec, bigReq)
	if bigRec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413, got %d", bigRec.Code)
	}
}
