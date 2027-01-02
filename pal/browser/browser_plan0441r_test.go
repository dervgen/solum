package browser

import "testing"

func TestValidateBrowserURL_AllowsPercentEncodedOAuthAndRejectsUnsafe(t *testing.T) {
	t.Parallel()

	oauthURL := "https://auth.example.com/authorize?client_id=cli&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcb&scope=openid%20profile"
	got, err := ValidateBrowserURL(oauthURL)
	if err != nil {
		t.Fatalf("expected RFC 3986 percent-encoded OAuth URL to pass, got %v", err)
	}
	if got != oauthURL {
		t.Fatalf("got %q, want %q", got, oauthURL)
	}

	for _, bad := range []string{
		"javascript:alert(1)",
		"https://auth.example.com/a b",
		"https://auth.example.com/a\"b",
		"https://auth.example.com/a'b",
		"https://auth.example.com/a`b",
		"https://auth.example.com/a\nb",
		"https://user:pass@auth.example.com/ok",
		"https://auth.example.com/ok#frag",
	} {
		if _, err := ValidateBrowserURL(bad); err == nil {
			t.Fatalf("expected unsafe URL %q to be rejected", bad)
		}
	}
}
