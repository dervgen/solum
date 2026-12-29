package spa

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"

	solumerrors "github.com/dervgen/solum/core/errors"
)

func TestSPAHandlerFeatures(t *testing.T) {
	fsys := fstest.MapFS{
		"dist/index.html":       {Data: []byte(`<html><head><base href="/__BASE__/"></head></html>`)},
		"dist/assets/app.js":    {Data: []byte(`console.log("ok")`)},
		"dist/.secret/leak.txt": {Data: []byte(`nope`)},
	}

	h, err := NewHandler(fsys, Options{
		DistSubdir:            "dist",
		BasePath:              "/console",
		BasePathSentinel:      "/__BASE__/",
		ContentSecurityPolicy: "default-src 'self'",
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	if !h.HasValidDist() {
		t.Fatalf("expected HasValidDist() == true")
	}

	// SPA route with dotted username falls back to rewritten index.html
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/console/users/alice.smith", http.NoBody))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `href="/console/"`) {
		t.Fatalf("unexpected SPA response: code=%d body=%q", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Content-Security-Policy") != "default-src 'self'" {
		t.Fatalf("missing CSP header")
	}

	// ETag 304 on index
	etag := rec.Header().Get("ETag")
	req304 := httptest.NewRequest(http.MethodGet, "/console/", http.NoBody)
	req304.Header.Set("If-None-Match", etag)
	rec304 := httptest.NewRecorder()
	h.ServeHTTP(rec304, req304)
	if rec304.Code != http.StatusNotModified {
		t.Fatalf("expected 304, got %d", rec304.Code)
	}

	// Static asset served with immutable cache
	recJS := httptest.NewRecorder()
	h.ServeHTTP(recJS, httptest.NewRequest(http.MethodGet, "/console/assets/app.js", http.NoBody))
	if recJS.Code != http.StatusOK || !strings.Contains(recJS.Header().Get("Cache-Control"), "immutable") {
		t.Fatalf("unexpected static response: code=%d cc=%q", recJS.Code, recJS.Header().Get("Cache-Control"))
	}

	// Missing static asset & dot segment & API path must 404 with canonical nested error envelope
	for _, p := range []string{"/console/assets/missing.js", "/console/.secret/leak.txt", "/console/api/v1/x"} {
		rec404 := httptest.NewRecorder()
		h.ServeHTTP(rec404, httptest.NewRequest(http.MethodGet, p, http.NoBody))
		if rec404.Code != http.StatusNotFound {
			t.Fatalf("%s: expected 404, got %d", p, rec404.Code)
		}
		if got := rec404.Header().Get("X-Content-Type-Options"); got != "nosniff" {
			t.Fatalf("%s: expected X-Content-Type-Options=nosniff, got %q", p, got)
		}
		var env solumerrors.Envelope
		if err := json.Unmarshal(rec404.Body.Bytes(), &env); err != nil {
			t.Fatalf("%s: decode 404 envelope failed: %v body=%q", p, err, rec404.Body.String())
		}
		if env.Error.Code != solumerrors.ECNotFound || env.Error.Message != "not found" {
			t.Fatalf("%s: unexpected 404 error envelope: %+v", p, env)
		}
	}
}

func TestSPAHandlerAutoUnwrapsDistSubdirAndStaticCORS(t *testing.T) {
	fsys := fstest.MapFS{
		"dist/index.html":             {Data: []byte(`<!doctype html><html><body>ok</body></html>`)},
		"dist/assets/index-123.js":    {Data: []byte(`console.log("hi");`)},
		"dist/assets/inter-400.woff2": {Data: []byte("wOF2\x00\x01\x00\x00dummy")},
	}
	h, err := NewHandler(fsys, Options{})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	if !h.HasValidDist() {
		t.Fatalf("expected auto-unwrapped dist/index.html to be valid")
	}

	recAsset := httptest.NewRecorder()
	h.ServeHTTP(recAsset, httptest.NewRequest(http.MethodGet, "/assets/index-123.js", http.NoBody))
	if recAsset.Code != http.StatusOK || recAsset.Header().Get("Access-Control-Allow-Origin") != "*" {
		t.Fatalf("expected 200 with ACAO:*, got %d acao=%q", recAsset.Code, recAsset.Header().Get("Access-Control-Allow-Origin"))
	}

	recFont := httptest.NewRecorder()
	h.ServeHTTP(recFont, httptest.NewRequest(http.MethodGet, "/assets/inter-400.woff2", http.NoBody))
	if recFont.Code != http.StatusOK || recFont.Header().Get("Content-Type") != "font/woff2" {
		t.Fatalf("expected 200 font/woff2, got %d ct=%q", recFont.Code, recFont.Header().Get("Content-Type"))
	}

	hEmpty, err := NewHandler(fstest.MapFS{"dist/.gitkeep": {Data: []byte{}}}, Options{})
	if err != nil {
		t.Fatalf("NewHandler empty: %v", err)
	}
	if hEmpty.HasValidDist() {
		t.Fatalf("expected HasValidDist() == false when index.html is missing")
	}
}
