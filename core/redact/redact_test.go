package redact

import (
	"fmt"
	"regexp"
	"strings"
	"testing"
)

func TestRedactorCustomPatternsAndHyphenatedKeys(t *testing.T) {
	r := NewRedactor()
	r.RegisterPatterns(
		PatternRule{Pattern: regexp.MustCompile(`\bapp_tok_[A-Za-z0-9_-]{12,}\b`)},
		PatternRule{Pattern: regexp.MustCompile(`\bapp_sec_[A-Za-z0-9_]{12,}\b`), Replacement: "app_sec_" + redactedMarker},
	)
	samples := []string{
		"tok=app_tok_abcdef1234567890",
		"sec=app_sec_1234567890abcdef",
		"figma=figd_AbCdEf1234567890XyZw",
		"meshy=msy_AbCdEf1234567890XyZw",
		"tripo=tsk_AbCdEf1234567890XyZw1234",
		`{"api-key":"my-super-secret-value"}`,
		`{"deviceCode":"dc_secret_value_123"}`,
		`{"xApiKey":"xapi_secret_value_123"}`,
		`{"databaseUrl":"postgres://user:superpass@host/db"}`,
		"connect postgres://admin:superpass@db.internal:5432/app",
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
			strings.Contains(out, "postgres://user:superpass@host/db") {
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

func TestRedactorFIFOEvictionDropsOldestNotLongest(t *testing.T) {
	r := NewRedactor()
	oldest := "oldest_short_secret_0001"
	r.RegisterSecret(oldest)
	newestLong := "newest_very_long_secret_" + strings.Repeat("Z", 80)
	for i := 0; i < maxRedactorLiterals+40; i++ {
		r.RegisterSecret(fmt.Sprintf("dyn_secret_%04d_payload", i))
	}
	r.RegisterSecret(newestLong)

	if got := r.RedactString("leak=" + newestLong); strings.Contains(got, newestLong) {
		t.Fatalf("expected newest long secret to remain redacted, got %q", got)
	}
	if got := r.RedactString("old=" + oldest); !strings.Contains(got, oldest) {
		t.Fatalf("expected oldest dynamic secret to be evicted by FIFO cap, got %q", got)
	}
}

func TestRedactorSensitiveMapKeysAlignedAndPinnedSecretSkipsDynamicFIFO(t *testing.T) {
	pinned := "pinned_bootstrap_secret_9999"
	r := NewRedactor(pinned)
	// Re-registering an already-pinned secret must not occupy dynamic FIFO slots.
	r.RegisterSecret(pinned)
	r.mu.RLock()
	dynamicCount := len(r.groups)
	r.mu.RUnlock()
	if dynamicCount != 0 {
		t.Fatalf("expected pinned secret not to enter dynamic groups, got %d", dynamicCount)
	}

	// Overflow dynamic FIFO well past cap; pinned secret must still be redacted.
	for i := 0; i < maxRedactorLiterals+20; i++ {
		r.RegisterSecret(fmt.Sprintf("ephemeral_%04d_token", i))
	}
	if got := r.RedactString("boot=" + pinned); strings.Contains(got, pinned) {
		t.Fatalf("pinned secret was evicted: %q", got)
	}

	// Every sensitiveMapKeys entry must be redacted by RedactAny.
	m := make(map[string]any, len(sensitiveMapKeys))
	for _, k := range sensitiveMapKeys {
		m[k] = "plain_secret_value_for_" + k
	}
	out, ok := r.RedactAny(m).(map[string]any)
	if !ok {
		t.Fatalf("expected map[string]any from RedactAny")
	}
	for _, k := range sensitiveMapKeys {
		if out[k] != redactedMarker {
			t.Errorf("RedactAny did not redact sensitive key %q: got %v", k, out[k])
		}
	}
}
