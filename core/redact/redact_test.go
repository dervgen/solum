package redact

import (
	"strings"
	"testing"
)

func TestRedactorGraftTokensAndHyphenatedKeys(t *testing.T) {
	r := NewRedactor()
	samples := []string{
		"tok=gagt1_abcdef1234567890",
		"plg=gplg1_abcdef1234567890",
		"key=gkey1_abcdef1234567890",
		"figma=figd_1234567890abcdef",
		"meshy=msy_1234567890abcdef",
		"tripo=tsk_AbCdEf1234567890XyZw",
		`{"api-key":"my-super-secret-value"}`,
		`{"deviceCode":"dc_secret_value_123"}`,
		`{"xApiKey":"xapi_secret_value_123"}`,
		`{"databaseUrl":"postgres://u:p@host/db"}`,
		"connect postgres://alice:superpass@db.internal:5432/app",
	}
	for _, s := range samples {
		out := r.RedactString(s)
		if !strings.Contains(out, "[REDACTED]") ||
			strings.Contains(out, "abcdef1234567890") ||
			strings.Contains(out, "1234567890abcdef") ||
			strings.Contains(out, "AbCdEf1234567890XyZw") ||
			strings.Contains(out, "my-super-secret-value") ||
			strings.Contains(out, "dc_secret_value_123") ||
			strings.Contains(out, "xapi_secret_value_123") ||
			strings.Contains(out, "superpass") ||
			strings.Contains(out, "postgres://u:p@host/db") {
			t.Errorf("RedactString(%q) leaked or failed to redact: %q", s, out)
		}
	}
	// Non-secret snake_case task identifiers must NOT be clobbered by tsk_ token rule.
	for _, safe := range []string{"tsk_create_workspace", "tsk_sync_status_ok", "tsk_pending_approval"} {
		if got := r.RedactString(safe); got != safe {
			t.Errorf("RedactString(%q) falsely redacted safe id: %q", safe, got)
		}
	}
}
