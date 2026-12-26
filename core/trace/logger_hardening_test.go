package trace

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
)

func TestNewLoggerNilRedactorStillRedactsAndStructSecretsRedacted(t *testing.T) {
	type secretCfg struct {
		Name        string `json:"name"`
		AccessToken string `json:"access_token"`
		Note        string `json:"note"`
		Count       int    `json:"count"`
	}
	var buf bytes.Buffer
	logger := NewLogger(LogConfig{Level: "info", Format: "json"}, &buf, nil, "v0.9.0")
	logger.Info("calling api with ghp_1234567890abcdef",
		slog.String("bearer", "Bearer gagt1_supersecretvalue12345"),
		slog.Any("cfg", secretCfg{
			Name:        "demo",
			AccessToken: "plain-secret-token",
			Note:        "contains ghp_abcdef1234567890",
			Count:       42,
		}),
	)
	out := buf.String()
	for _, forbidden := range []string{"ghp_1234567890abcdef", "gagt1_supersecretvalue12345", "plain-secret-token", "ghp_abcdef1234567890"} {
		if strings.Contains(out, forbidden) {
			t.Fatalf("expected secret %q to be redacted in logger output: %s", forbidden, out)
		}
	}
	if !strings.Contains(out, `"count":42`) || !strings.Contains(out, `"name":"demo"`) {
		t.Fatalf("expected non-secret struct fields preserved, got: %s", out)
	}
}
