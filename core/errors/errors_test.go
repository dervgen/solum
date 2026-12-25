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
