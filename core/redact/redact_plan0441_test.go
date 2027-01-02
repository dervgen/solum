package redact

import (
	"strings"
	"testing"
)

func TestRedactFragmentAndCyclicAnySafety(t *testing.T) {
	t.Parallel()

	r := NewRedactor()
	out := r.RedactString("https://app.example/callback#access_token=supersecret123&state=xyz")
	if strings.Contains(out, "supersecret123") {
		t.Fatalf("expected fragment access_token to be redacted, got %q", out)
	}

	cyclic := make(map[string]any)
	cyclic["self"] = cyclic
	res := r.RedactAny(cyclic)
	if res == nil {
		t.Fatal("expected non-nil redacted result for cyclic map")
	}
}
