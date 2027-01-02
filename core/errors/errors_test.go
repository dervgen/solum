package errors

import (
	"encoding/json"
	stderrors "errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestAppErrorAndWriteHTTP(t *testing.T) {
	wrapped := stderrors.New("db timeout")
	err := NotFound("item missing").WithError(wrapped).WithDetails(map[string]string{"id": "42"}).WithFixHint("check id")
	if !stderrors.Is(err, wrapped) {
		t.Fatalf("expected Unwrap to match wrapped error")
	}
	if err.HTTPStatus() != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", err.HTTPStatus())
	}

	rec := httptest.NewRecorder()
	WriteHTTP(rec, err)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected status 404, got %d", rec.Code)
	}
	var env Envelope
	if decErr := json.Unmarshal(rec.Body.Bytes(), &env); decErr != nil {
		t.Fatalf("decode envelope: %v", decErr)
	}
	if env.Error.Code != ECNotFound || env.Error.Message != "item missing" || env.Error.AgentFixHint != "check id" {
		t.Fatalf("unexpected envelope: %+v", env)
	}

	// Non-AppError must not leak internal message
	rec2 := httptest.NewRecorder()
	WriteHTTP(rec2, stderrors.New("secret sql password"))
	if rec2.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500, got %d", rec2.Code)
	}
	if body := rec2.Body.String(); body == "" || body == "secret sql password" {
		t.Fatalf("unexpected body: %q", body)
	}
	var env2 Envelope
	if decErr := json.Unmarshal(rec2.Body.Bytes(), &env2); decErr != nil {
		t.Fatalf("decode env2: %v", decErr)
	}
	if env2.Error.Message != "internal server error" || env2.Error.Code != ECInternalError {
		t.Fatalf("internal error leaked or wrong code: %+v", env2)
	}
}

func TestResponder_InjectedLocaleLookup(t *testing.T) {
	resp := NewResponder(func(code ErrorCode, locale string) (string, bool) {
		if code == ECNotFound && locale == "zh-CN" {
			return "资源不存在", true
		}
		return "", false
	})

	rec := httptest.NewRecorder()
	resp.WriteHTTP(rec, "zh-CN", NotFound("item missing"))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", rec.Code)
	}
	var env Envelope
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode envelope: %v", err)
	}
	if env.Error.Code != ECNotFound || env.Error.Message != "资源不存在" {
		t.Fatalf("expected localized message, got %+v", env)
	}

	// Non-AppError must still be redacted.
	rec500 := httptest.NewRecorder()
	resp.WriteHTTP(rec500, "en", stderrors.New("db password leaked"))
	if rec500.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500, got %d", rec500.Code)
	}
	var env500 Envelope
	if err := json.Unmarshal(rec500.Body.Bytes(), &env500); err != nil {
		t.Fatalf("decode env500: %v", err)
	}
	if env500.Error.Message != "internal server error" {
		t.Fatalf("expected redacted 500 message, got %+v", env500)
	}
}

func TestWriteHTTPWithOptions_RequestIDAndHint(t *testing.T) {
	rec := httptest.NewRecorder()
	WriteHTTPWithOptions(rec, BadRequest("invalid payload").WithFixHint("supply valid JSON"), WithRespondRequestID("req-435-01"))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", rec.Code)
	}
	var env Envelope
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode envelope: %v", err)
	}
	if env.Error.RequestID != "req-435-01" || env.Error.AgentFixHint != "supply valid JSON" || env.Error.Code != ECBadRequest {
		t.Fatalf("unexpected envelope: %+v", env.Error)
	}

	// Non-AppError preserves request_id while redacting message.
	rec500 := httptest.NewRecorder()
	WriteHTTPWithOptions(rec500, stderrors.New("sensitive stack"), WithRespondRequestID("req-435-500"))
	var env500 Envelope
	if err := json.Unmarshal(rec500.Body.Bytes(), &env500); err != nil {
		t.Fatalf("decode env500: %v", err)
	}
	if env500.Error.RequestID != "req-435-500" || env500.Error.Message != "internal server error" {
		t.Fatalf("unexpected 500 envelope: %+v", env500.Error)
	}
}
