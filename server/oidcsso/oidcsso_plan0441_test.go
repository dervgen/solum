package oidcsso

import (
	"testing"
)

func TestSanitizeRedirectTargetBlocksControlCharsAndExternalFallback(t *testing.T) {
	t.Parallel()

	if got := SanitizeRedirectTarget("/ok\r\nSet-Cookie: a=b", "/safe"); got != "/safe" {
		t.Fatalf("expected control-char target to fall back to /safe, got %q", got)
	}
	if got := SanitizeRedirectTarget("//evil.example", "https://evil.example/pwn"); got != "/" {
		t.Fatalf("expected untrusted external fallback to collapse to /, got %q", got)
	}
	if got := SanitizeRedirectTarget("", "//evil.example"); got != "/" {
		t.Fatalf("expected protocol-relative fallback to collapse to /, got %q", got)
	}
	if got := SanitizeRedirectTarget("/dashboard?tab=1", "/home"); got != "/dashboard?tab=1" {
		t.Fatalf("unexpected valid redirect result: %q", got)
	}
}
