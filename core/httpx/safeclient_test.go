package httpx

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestValidateSafeHTTPSURL(t *testing.T) {
	valid := []string{
		"https://registry.npmjs.org",
		"https://pypi.org/simple/",
		"https://ghcr.io/v2/",
		"https://1.1.1.1/api",
	}
	for _, raw := range valid {
		u, err := ValidateSafeHTTPSURL(raw)
		if err != nil {
			t.Errorf("ValidateSafeHTTPSURL(%q) unexpected error: %v", raw, err)
		}
		if u == nil || u.Scheme != "https" {
			t.Errorf("ValidateSafeHTTPSURL(%q) returned invalid url %#v", raw, u)
		}
	}

	invalid := []struct {
		name string
		raw  string
	}{
		{"empty", ""},
		{"http_scheme", "http://registry.npmjs.org"},
		{"userinfo", "https://user:pass@registry.npmjs.org"},
		{"whitespace", "https://registry.npmjs.org/foo bar"},
		{"missing_host", "https:///path"},
		{"localhost", "https://localhost:8080"},
		{"sub_localhost", "https://api.localhost"},
		{"dot_local", "https://registry.local"},
		{"dot_internal", "https://metadata.google.internal"},
		{"loopback_v4", "https://127.0.0.1:8443"},
		{"loopback_v6", "https://[::1]:8443"},
		{"private_10", "https://10.0.0.5/registry"},
		{"private_192", "https://192.168.1.10/registry"},
		{"metadata_ip", "https://169.254.169.254/latest/meta-data/"},
		{"cgnat_mesh", "https://100.64.0.1/api"},
	}
	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			if u, err := ValidateSafeHTTPSURL(tc.raw); err == nil {
				t.Errorf("ValidateSafeHTTPSURL(%q) succeeded with %v; want error", tc.raw, u)
			}
		})
	}
}

func TestSafeDialContextBlocksLoopbackAndMetadata(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	client := NewSafeHTTPClient(2 * time.Second)
	resp, err := client.Get(srv.URL)
	if err == nil {
		_ = resp.Body.Close()
		t.Fatalf("NewSafeHTTPClient allowed loopback request to %s", srv.URL)
	}
	if !strings.Contains(err.Error(), "refusing connection to restricted IP") {
		t.Fatalf("unexpected error for loopback request: %v", err)
	}

	dial := SafeDialContext(&net.Dialer{Timeout: time.Second})
	for _, addr := range []string{"169.254.169.254:80", "10.0.0.1:443", "[::1]:8080", "100.64.0.1:443"} {
		conn, dErr := dial(context.Background(), "tcp", addr)
		if dErr == nil {
			_ = conn.Close()
			t.Fatalf("SafeDialContext allowed restricted address %s", addr)
		}
		if !strings.Contains(dErr.Error(), "refusing connection to restricted IP") {
			t.Fatalf("SafeDialContext(%s) unexpected error: %v", addr, dErr)
		}
	}
}
