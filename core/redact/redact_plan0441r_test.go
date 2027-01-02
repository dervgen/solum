package redact

import "testing"

func TestRedactAny_CyclicSliceDoesNotOverflow(t *testing.T) {
	t.Parallel()

	r := NewRedactor()
	s := make([]any, 1)
	s[0] = s
	out := r.RedactAny(s)
	if out == nil {
		t.Fatal("expected non-nil redacted output for cyclic slice")
	}

	m := map[string]any{"token": "secret123"}
	nested := []any{m}
	m["loop"] = nested
	outMap, ok := r.RedactAny(m).(map[string]any)
	if !ok {
		t.Fatalf("expected map output, got %T", out)
	}
	if outMap["token"] != redactedMarker {
		t.Fatalf("expected token redacted, got %v", outMap["token"])
	}

	ms := []map[string]any{m}
	outMS := r.RedactAny(ms)
	if outMS == nil {
		t.Fatal("expected non-nil redacted output for []map[string]any cycle")
	}
}
