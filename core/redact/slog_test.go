package redact

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
)

func TestNewSlogHandlerRedactsMessageAndAttributes(t *testing.T) {
	var buf bytes.Buffer
	base := slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})
	logger := slog.New(NewSlogHandler(base, nil)).With("token", "Bearer secret-jwt-token-12345")

	logger.Info("connecting with key sk-proj-abcdefghijklmnopqrstuvwxyz1234",
		"authorization", "Bearer another-secret-token",
		"password", "super-secret-pass",
		"safe_field", "ok",
		slog.Group("nested", slog.String("api_key", "ghp_1234567890abcdef1234567890abcdef1234")),
	)

	out := buf.String()
	for _, secret := range []string{
		"secret-jwt-token-12345",
		"another-secret-token",
		"super-secret-pass",
		"sk-proj-abcdefghijklmnopqrstuvwxyz1234",
		"ghp_1234567890abcdef1234567890abcdef1234",
	} {
		if strings.Contains(out, secret) {
			t.Fatalf("redacted slog output leaked %q: %s", secret, out)
		}
	}
	if !strings.Contains(out, `"safe_field":"ok"`) {
		t.Fatalf("expected non-secret field preserved, got: %s", out)
	}
}
