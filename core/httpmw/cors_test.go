package httpmw

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

func hasVaryToken(h http.Header, token string) bool {
	for _, v := range h.Values("Vary") {
		for _, part := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(part), token) {
				return true
			}
		}
	}
	return false
}

func TestCORSHTTP_AllowedOriginAndCaseInsensitiveMatch(t *testing.T) {
	nextCalled := false
	mw := CORSHTTP(CORSConfig{
		AllowedOrigins:   []string{"https://App.Example.com:8443"},
		ExposedHeaders:   []string{"X-Request-ID", "ETag"},
		AllowCredentials: true,
	})
	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		nextCalled = true
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodGet, "/v1/items", http.NoBody)
	req.Header.Set("Origin", "https://app.example.com:8443")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if !nextCalled {
		t.Fatal("expected next handler to be called")
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "https://app.example.com:8443" {
		t.Fatalf("ACAO = %q, want %q", got, "https://app.example.com:8443")
	}
	if got := rec.Header().Get("Access-Control-Allow-Credentials"); got != "true" {
		t.Fatalf("ACAC = %q, want true", got)
	}
	if got := rec.Header().Get("Access-Control-Expose-Headers"); got != "X-Request-ID, ETag" {
		t.Fatalf("ACEH = %q, want %q", got, "X-Request-ID, ETag")
	}
	if !hasVaryToken(rec.Header(), "Origin") {
		t.Fatalf("expected Vary: Origin, got %v", rec.Header().Values("Vary"))
	}
}

func TestCORSHTTP_DisallowedOriginsRejectedWithoutACAO(t *testing.T) {
	mw := CORSHTTP(CORSConfig{
		AllowedOrigins:   []string{"https://app.example.com"},
		ExposedHeaders:   []string{"X-Request-ID"},
		AllowCredentials: true,
	})
	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	disallowed := []string{
		"https://evil.example.com",
		"http://app.example.com",
		"https://app.example.com:8443",
		"https://app.example.com.evil.com",
		"https://app.example.com/path",
		"null",
		"*",
	}

	for _, origin := range disallowed {
		req := httptest.NewRequest(http.MethodGet, "/v1/items", http.NoBody)
		req.Header.Set("Origin", origin)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "" {
			t.Fatalf("origin %q unexpectedly received ACAO=%q", origin, got)
		}
		if got := rec.Header().Get("Access-Control-Allow-Credentials"); got != "" {
			t.Fatalf("origin %q unexpectedly received ACAC=%q", origin, got)
		}
		if got := rec.Header().Get("Access-Control-Expose-Headers"); got != "" {
			t.Fatalf("origin %q unexpectedly received ACEH=%q", origin, got)
		}
		if !hasVaryToken(rec.Header(), "Origin") {
			t.Fatalf("origin %q missing Vary: Origin", origin)
		}
	}
}

func TestCORSHTTP_WildcardAllowedOnlyWithoutCredentials(t *testing.T) {
	// Wildcard with AllowCredentials=false sets ACAO: *
	mwPublic := CORSHTTP(CORSConfig{
		AllowedOrigins:   []string{"*"},
		AllowCredentials: false,
	})
	handlerPublic := mwPublic(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodGet, "/v1/public", http.NoBody)
	req.Header.Set("Origin", "https://any.example.com")
	rec := httptest.NewRecorder()
	handlerPublic.ServeHTTP(rec, req)

	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "*" {
		t.Fatalf("public wildcard ACAO = %q, want *", got)
	}
	if got := rec.Header().Get("Access-Control-Allow-Credentials"); got != "" {
		t.Fatalf("public wildcard unexpectedly set ACAC=%q", got)
	}

	// Wildcard with AllowCredentials=true MUST be refused (no ACAO, no ACAC).
	mwCreds := CORSHTTP(CORSConfig{
		AllowedOrigins:   []string{"*"},
		AllowCredentials: true,
	})
	handlerCreds := mwCreds(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req2 := httptest.NewRequest(http.MethodGet, "/v1/private", http.NoBody)
	req2.Header.Set("Origin", "https://any.example.com")
	rec2 := httptest.NewRecorder()
	handlerCreds.ServeHTTP(rec2, req2)

	if got := rec2.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Fatalf("wildcard with AllowCredentials=true must refuse ACAO, got %q", got)
	}
	if got := rec2.Header().Get("Access-Control-Allow-Credentials"); got != "" {
		t.Fatalf("wildcard with AllowCredentials=true must refuse ACAC, got %q", got)
	}
	if !hasVaryToken(rec2.Header(), "Origin") {
		t.Fatal("expected Vary: Origin even when wildcard is refused")
	}
}

func TestCORSHTTP_PreflightOptions204AndVaryHeaders(t *testing.T) {
	nextCalled := false
	mw := CORSHTTP(CORSConfig{
		AllowedOrigins:   []string{"https://console.example.com"},
		AllowedMethods:   []string{"GET", "POST", "DELETE"},
		AllowedHeaders:   []string{"Authorization", "Content-Type"},
		MaxAgeSeconds:    600,
		AllowCredentials: true,
	})
	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		nextCalled = true
		w.WriteHeader(http.StatusOK)
	}))

	// Allowed preflight
	req := httptest.NewRequest(http.MethodOptions, "/v1/jobs", http.NoBody)
	req.Header.Set("Origin", "https://console.example.com")
	req.Header.Set("Access-Control-Request-Method", "POST")
	req.Header.Set("Access-Control-Request-Headers", "Authorization, Content-Type")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if nextCalled {
		t.Fatal("preflight OPTIONS should not invoke next handler")
	}
	if rec.Code != http.StatusNoContent {
		t.Fatalf("preflight status = %d, want 204", rec.Code)
	}
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "https://console.example.com" {
		t.Fatalf("ACAO = %q, want https://console.example.com", got)
	}
	if got := rec.Header().Get("Access-Control-Allow-Methods"); got != "GET, POST, DELETE" {
		t.Fatalf("ACAM = %q, want GET, POST, DELETE", got)
	}
	if got := rec.Header().Get("Access-Control-Allow-Headers"); got != "Authorization, Content-Type" {
		t.Fatalf("ACAH = %q, want Authorization, Content-Type", got)
	}
	if got := rec.Header().Get("Access-Control-Max-Age"); got != "600" {
		t.Fatalf("ACMA = %q, want 600", got)
	}
	if got := rec.Header().Get("Access-Control-Allow-Credentials"); got != "true" {
		t.Fatalf("ACAC = %q, want true", got)
	}
	for _, token := range []string{"Origin", "Access-Control-Request-Method", "Access-Control-Request-Headers"} {
		if !hasVaryToken(rec.Header(), token) {
			t.Fatalf("preflight missing Vary token %q in %v", token, rec.Header().Values("Vary"))
		}
	}

	// Disallowed preflight: 204 No Content without ACAO, Vary headers present, next not invoked.
	badReq := httptest.NewRequest(http.MethodOptions, "/v1/jobs", http.NoBody)
	badReq.Header.Set("Origin", "https://attacker.example.com")
	badReq.Header.Set("Access-Control-Request-Method", "DELETE")
	badRec := httptest.NewRecorder()
	handler.ServeHTTP(badRec, badReq)

	if nextCalled {
		t.Fatal("disallowed preflight OPTIONS should not invoke next handler")
	}
	if badRec.Code != http.StatusNoContent {
		t.Fatalf("disallowed preflight status = %d, want 204", badRec.Code)
	}
	if got := badRec.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Fatalf("disallowed preflight unexpectedly set ACAO=%q", got)
	}
	if got := badRec.Header().Get("Access-Control-Allow-Methods"); got != "" {
		t.Fatalf("disallowed preflight unexpectedly set ACAM=%q", got)
	}
	for _, token := range []string{"Origin", "Access-Control-Request-Method", "Access-Control-Request-Headers"} {
		if !hasVaryToken(badRec.Header(), token) {
			t.Fatalf("disallowed preflight missing Vary token %q", token)
		}
	}
}

func TestCORSHTTP_NoOriginHeaderStillSetsVaryOrigin(t *testing.T) {
	mw := CORSHTTP(CORSConfig{
		AllowedOrigins: []string{"https://app.example.com"},
	})
	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodGet, "/healthz", http.NoBody)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Fatalf("unexpected ACAO without Origin header: %q", got)
	}
	if !slices.Contains(rec.Header().Values("Vary"), "Origin") {
		t.Fatalf("expected Vary: Origin, got %v", rec.Header().Values("Vary"))
	}
}
