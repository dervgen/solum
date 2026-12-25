package envelope

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestIsDisallowedDialIPComprehensive(t *testing.T) {
	blocked := []string{
		"127.0.0.1",
		"127.255.255.254",
		"10.0.0.1",
		"172.16.0.1",
		"192.168.1.1",
		"169.254.169.254",
		"100.64.0.1",
		"100.127.255.254",
		"192.0.0.1",
		"198.18.0.1",
		"240.0.0.1",
		"255.255.255.255",
		"0.0.0.0",
		"::1",
		"fe80::1",
		"fc00::1",
		"fd00:ec2::254",
		"::ffff:127.0.0.1",
		"::ffff:169.254.169.254",
		"::ffff:100.64.0.2",
		"64:ff9b::127.0.0.1",
		"64:ff9b:1::1",
		"::127.0.0.1",
		"fec0::1",
		"2002:7f00:1::1",
		"2001:0000:4136:e378:8000:63bf:3fff:fdd2",
	}
	for _, raw := range blocked {
		ip := net.ParseIP(raw)
		if ip == nil {
			t.Fatalf("failed to parse test IP %q", raw)
		}
		if !IsDisallowedDialIP(ip) {
			t.Errorf("expected %s to be blocked by IsDisallowedDialIP", raw)
		}
	}

	allowed := []string{"1.1.1.1", "8.8.8.8", "140.82.121.6", "2606:4700:4700::1111"}
	for _, raw := range allowed {
		ip := net.ParseIP(raw)
		if ip == nil {
			t.Fatalf("failed to parse public test IP %q", raw)
		}
		if IsDisallowedDialIP(ip) {
			t.Errorf("expected public IP %s to be allowed", raw)
		}
	}
}

func TestNewSafeHTTPClientDisablesProxyAndRedirects(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:9")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:9")

	cli := NewSafeHTTPClient(2 * time.Second)
	if tr, ok := cli.Transport.(*http.Transport); !ok || tr.Proxy != nil {
		t.Fatalf("expected *http.Transport with nil Proxy, got %T", cli.Transport)
	}
	req := httptest.NewRequest(http.MethodGet, "https://example.com/start", http.NoBody)
	if err := cli.CheckRedirect(req, []*http.Request{req}); !errors.Is(err, http.ErrUseLastResponse) {
		t.Fatalf("expected http.ErrUseLastResponse from CheckRedirect, got %v", err)
	}
}

func TestOpenEnvelopeRejectsTamperedCiphertext(t *testing.T) {
	key, err := DecodeMasterKey("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := SealEnvelope(key, "domain-a", []byte("secret-payload"))
	if err != nil {
		t.Fatal(err)
	}
	var env Envelope
	if err := json.Unmarshal(sealed, &env); err != nil {
		t.Fatalf("unmarshal envelope: %v", err)
	}
	ctBytes, err := base64.StdEncoding.DecodeString(env.Ciphertext)
	if err != nil || len(ctBytes) == 0 {
		t.Fatalf("decode ciphertext: len=%d err=%v", len(ctBytes), err)
	}
	ctBytes[0] ^= 0xff
	env.Ciphertext = base64.StdEncoding.EncodeToString(ctBytes)
	tampered, err := json.Marshal(env)
	if err != nil {
		t.Fatalf("marshal tampered envelope: %v", err)
	}
	if _, err := OpenEnvelope(key, "domain-a", tampered); err == nil {
		t.Fatal("expected OpenEnvelope to reject tampered AES-GCM ciphertext")
	}
}

func TestValidateSafeHostBracketedIPv6AndMalformedBrackets(t *testing.T) {
	blocked := []string{
		"[::1]",
		" [::1] ",
		"[fd00:ec2::254]",
		"[fe80::1]",
		"[fc00::1]",
		"[::ffff:127.0.0.1]",
		"[::ffff:169.254.169.254]",
		"[64:ff9b::127.0.0.1]",
		"[::1%eth0]",
		"[]",
		"[::1",
		"::1]",
		"[[::1]]",
		"[::1].",
		"[127.0.0.1]",
		"[1.1.1.1]",
		"[example.com]",
		"example[.com",
		"example].com",
	}
	for _, host := range blocked {
		if err := ValidateSafeHost(host); err == nil {
			t.Errorf("expected ValidateSafeHost(%q) to reject host, got nil", host)
		}
	}

	allowed := []string{
		"[2606:4700:4700::1111]",
		"2606:4700:4700::1111",
		"1.1.1.1",
		"example.com",
	}
	for _, host := range allowed {
		if err := ValidateSafeHost(host); err != nil {
			t.Errorf("expected ValidateSafeHost(%q) to succeed, got %v", host, err)
		}
	}
}
