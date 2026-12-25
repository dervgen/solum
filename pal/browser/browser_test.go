package browser

import "testing"

func TestValidateBrowserURL(t *testing.T) {
	if got, err := ValidateBrowserURL("https://example.com/auth?code=ABCD-1234"); err != nil || got != "https://example.com/auth?code=ABCD-1234" {
		t.Fatalf("expected valid https url, got %q err=%v", got, err)
	}
	if _, err := ValidateBrowserURL("http://127.0.0.1:8080/cb"); err != nil {
		t.Fatalf("expected loopback http allowed, got %v", err)
	}
	for _, bad := range []string{
		"",
		"http://example.com/insecure",
		"javascript:alert(1)",
		"https://user:pass@example.com/",
		"https://example.com/#frag",
		"https://example.com/\nfoo",
	} {
		if _, err := ValidateBrowserURL(bad); err == nil {
			t.Errorf("expected ValidateBrowserURL(%q) to fail", bad)
		}
	}
}
