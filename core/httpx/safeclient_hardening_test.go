package httpx

import "testing"

func TestValidateSafeHTTPSURLBlocksNumericHexAndZoneHosts(t *testing.T) {
	blocked := []string{
		"https://0x7f000001/pkg",
		"https://2130706433/pkg",
		"https://127.1/pkg",
		"https://0177.0.0.1/pkg",
		"https://[fe80::1%25eth0]/pkg",
		"https://metadata.google.internal/computeMetadata/v1/",
		"https://service.local/api",
	}
	for _, raw := range blocked {
		if _, err := ValidateSafeHTTPSURL(raw); err == nil {
			t.Errorf("expected ValidateSafeHTTPSURL to reject %q", raw)
		}
	}
}
