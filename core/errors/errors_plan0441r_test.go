package errors

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestResponder_WriteHTTPWithOptionsPropagatesRequestIDAndFixHint(t *testing.T) {
	t.Parallel()

	resp := NewResponder(nil)
	rec := httptest.NewRecorder()
	resp.WriteCodeHTTPWithOptions(rec, "en", http.StatusBadRequest, ECValidationFailed, "bad input",
		WithRespondRequestID("req-441r"),
		WithRespondHint("pass valid JSON"),
	)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", rec.Code)
	}
	var env struct {
		Error struct {
			Code         string `json:"code"`
			RequestID    string `json:"request_id"`
			AgentFixHint string `json:"agent_fix_hint"`
		} `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	if env.Error.RequestID != "req-441r" || env.Error.AgentFixHint != "pass valid JSON" {
		t.Fatalf("unexpected envelope: %+v", env.Error)
	}
}
