package httpx

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
)

func TestNormalizeAndValidateBasePath(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"", ""},
		{"   ", ""},
		{"/", ""},
		{"///", ""},
		{"gemini-dev", "/gemini-dev"},
		{"/gemini-dev/", "/gemini-dev"},
		{"  /gemini-dev/sub/// ", "/gemini-dev/sub"},
		{" /a / ", "/a"},
		{"/  /", ""},
		{"/a//b", "/a/b"},
		{"//evil.com", "//evil.com"},
	}
	for _, tc := range cases {
		if got := NormalizeBasePath(tc.in); got != tc.want {
			t.Fatalf("NormalizeBasePath(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	for _, ok := range []string{"", "/gemini-dev", "/a/b-c_1.0"} {
		if !IsSafeBasePath(ok) {
			t.Fatalf("expected IsSafeBasePath(%q) = true", ok)
		}
	}
	for _, bad := range []string{"//evil.com", "gemini-dev", "/a?b", "/a#b", "/a/../b", "/a\\b", "/a\"b", "/a b"} {
		if IsSafeBasePath(bad) {
			t.Fatalf("expected IsSafeBasePath(%q) = false", bad)
		}
	}
}

func TestBasePathPrefixes(t *testing.T) {
	if got := BasePathPrefixes(""); !reflect.DeepEqual(got, []string{""}) {
		t.Fatalf("BasePathPrefixes(\"\") = %v", got)
	}
	if got := BasePathPrefixes("/gemini-dev"); !reflect.DeepEqual(got, []string{"", "/gemini-dev"}) {
		t.Fatalf("BasePathPrefixes(\"/gemini-dev\") = %v", got)
	}
}

func TestWriteJSONAndErrorCodeForStatus(t *testing.T) {
	rec := httptest.NewRecorder()
	WriteJSON(rec, http.StatusOK, map[string]string{"status": "ok"})
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("missing security headers: %v", rec.Header())
	}
	var body map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["status"] != "ok" {
		t.Fatalf("unexpected WriteJSON body: %v", body)
	}
	if got := ErrorCodeForStatus(http.StatusConflict); got != "conflict" {
		t.Fatalf("ErrorCodeForStatus(409) = %q, want conflict", got)
	}
}
