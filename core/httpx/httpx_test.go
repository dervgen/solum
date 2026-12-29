package httpx

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	solumerrors "github.com/dervgen/solum/core/errors"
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

func TestWriteErrorEnvelope(t *testing.T) {
	cases := []struct {
		name     string
		msg      string
		wantCode solumerrors.ErrorCode
		status   int
	}{
		{name: "bad request", status: http.StatusBadRequest, msg: "invalid payload", wantCode: solumerrors.ECBadRequest},
		{name: "unauthorized", status: http.StatusUnauthorized, msg: "missing token", wantCode: solumerrors.ECUnauthorized},
		{name: "forbidden", status: http.StatusForbidden, msg: "access denied", wantCode: solumerrors.ECForbidden},
		{name: "not found", status: http.StatusNotFound, msg: "resource missing", wantCode: solumerrors.ECNotFound},
		{name: "conflict", status: http.StatusConflict, msg: "already exists", wantCode: solumerrors.ECConflict},
		{name: "body too large", status: http.StatusRequestEntityTooLarge, msg: "payload exceeds limit", wantCode: solumerrors.ECBadRequest},
		{name: "unsupported media type", status: http.StatusUnsupportedMediaType, msg: "unsupported content type", wantCode: solumerrors.ECBadRequest},
		{name: "validation failed", status: http.StatusUnprocessableEntity, msg: "invalid field", wantCode: solumerrors.ECValidationFailed},
		{name: "rate limited", status: http.StatusTooManyRequests, msg: "too many requests", wantCode: solumerrors.ECRateLimitExceeded},
		{name: "internal error", status: http.StatusInternalServerError, msg: "internal server error", wantCode: solumerrors.ECInternalError},
		{name: "service unavailable", status: http.StatusServiceUnavailable, msg: "upstream unavailable", wantCode: solumerrors.ECInternalError},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			WriteErrorEnvelope(rec, tc.status, tc.msg)

			if rec.Code != tc.status {
				t.Fatalf("status = %d, want %d", rec.Code, tc.status)
			}
			if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
				t.Fatalf("X-Content-Type-Options = %q, want nosniff", got)
			}
			var env solumerrors.Envelope
			if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
				t.Fatalf("decode error envelope: %v", err)
			}
			if env.Error.Code != tc.wantCode || env.Error.Message != tc.msg {
				t.Fatalf("envelope = %+v, want code=%q msg=%q", env.Error, tc.wantCode, tc.msg)
			}
		})
	}
}
