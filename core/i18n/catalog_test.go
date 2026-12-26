package i18n

import (
	"testing"
)

func TestCatalog_ExactLocaleMatch(t *testing.T) {
	msg, ok := DefaultCatalog.Lookup("SOLUM_NOT_FOUND", "en")
	if !ok {
		t.Fatal("expected to find SOLUM_NOT_FOUND in en")
	}
	if msg != "Resource not found" {
		t.Fatalf("expected 'Resource not found', got %q", msg)
	}

	msg, ok = DefaultCatalog.Lookup("SOLUM_NOT_FOUND", "zh-CN")
	if !ok {
		t.Fatal("expected to find SOLUM_NOT_FOUND in zh-CN")
	}
	if msg != "资源不存在" {
		t.Fatalf("expected '资源不存在', got %q", msg)
	}
}

func TestCatalog_LanguageFallback(t *testing.T) {
	// "zh" is not a directory, so it should not match directly.
	// Since there's no "zh" directory, it falls back to "en".
	msg, ok := DefaultCatalog.Lookup("SOLUM_BAD_REQUEST", "zh")
	if !ok {
		t.Fatal("expected fallback to en for zh")
	}
	if msg != "Bad request" {
		t.Fatalf("expected fallback to 'Bad request', got %q", msg)
	}
}

func TestCatalog_RegionToLanguageFallback(t *testing.T) {
	// "zh-TW" doesn't exist, should try "zh" (doesn't exist), then "en".
	msg, ok := DefaultCatalog.Lookup("SOLUM_FORBIDDEN", "zh-TW")
	if !ok {
		t.Fatal("expected fallback to en for zh-TW")
	}
	if msg != "Access denied" {
		t.Fatalf("expected 'Access denied', got %q", msg)
	}
}

func TestCatalog_MissingCode(t *testing.T) {
	_, ok := DefaultCatalog.Lookup("NONEXISTENT_CODE", "en")
	if ok {
		t.Fatal("expected Lookup to return false for nonexistent code")
	}
}

func TestCatalog_AllEnglishCodes(t *testing.T) {
	codes := []string{
		"SOLUM_BAD_REQUEST",
		"SOLUM_UNAUTHORIZED",
		"SOLUM_FORBIDDEN",
		"SOLUM_NOT_FOUND",
		"SOLUM_CONFLICT",
		"SOLUM_INTERNAL_ERROR",
		"SOLUM_RATE_LIMIT_EXCEEDED",
		"SOLUM_VALIDATION_FAILED",
		"SOLUM_FEATURE_DISABLED",
	}
	for _, code := range codes {
		msg, ok := DefaultCatalog.Lookup(code, "en")
		if !ok {
			t.Errorf("missing en translation for %q", code)
		}
		if msg == "" {
			t.Errorf("empty en translation for %q", code)
		}
	}
}

func TestCatalog_AllChineseCodes(t *testing.T) {
	codes := []string{
		"SOLUM_BAD_REQUEST",
		"SOLUM_UNAUTHORIZED",
		"SOLUM_FORBIDDEN",
		"SOLUM_NOT_FOUND",
		"SOLUM_CONFLICT",
		"SOLUM_INTERNAL_ERROR",
		"SOLUM_RATE_LIMIT_EXCEEDED",
		"SOLUM_VALIDATION_FAILED",
		"SOLUM_FEATURE_DISABLED",
	}
	for _, code := range codes {
		msg, ok := DefaultCatalog.Lookup(code, "zh-CN")
		if !ok {
			t.Errorf("missing zh-CN translation for %q", code)
		}
		if msg == "" {
			t.Errorf("empty zh-CN translation for %q", code)
		}
	}
}

func TestNewCatalog_FromEmbeddedFS(t *testing.T) {
	// Verify that the package-level catalog was loaded successfully.
	if DefaultCatalog == nil {
		t.Fatal("DefaultCatalog should not be nil")
	}
	if len(DefaultCatalog.messages) < 2 {
		t.Fatalf("expected at least 2 locales, got %d", len(DefaultCatalog.messages))
	}
}
