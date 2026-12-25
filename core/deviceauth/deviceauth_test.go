package deviceauth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/dervgen/solum/core/clock"
)

func TestGenerateAndValidateCodes(t *testing.T) {
	id, err := GenerateHexID("dc_", 16)
	if err != nil {
		t.Fatalf("GenerateHexID: %v", err)
	}
	if !strings.HasPrefix(id, "dc_") || len(id) != len("dc_")+32 {
		t.Fatalf("unexpected hex ID %q", id)
	}
	if _, err := GenerateHexID("dc_", 0); err == nil {
		t.Fatal("expected error for non-positive numBytes")
	}

	seen := make(map[string]bool, 64)
	for range 64 {
		uc, err := GenerateUserCode()
		if err != nil {
			t.Fatalf("GenerateUserCode: %v", err)
		}
		if err := ValidateUserCode(uc); err != nil {
			t.Fatalf("ValidateUserCode(%q): %v", uc, err)
		}
		seen[uc] = true
	}
	if len(seen) < 60 {
		t.Fatalf("expected high entropy in generated codes, got %d unique", len(seen))
	}

	if err := ValidateUserCode(" abcd-2345 "); err != nil {
		t.Fatalf("expected normalized code to pass: %v", err)
	}
	for _, bad := range []string{"", "ABC-1234", "ABCD1234", "ABCD-123!", "ABCD-12345"} {
		if err := ValidateUserCode(bad); err == nil {
			t.Fatalf("expected ValidateUserCode(%q) to fail", bad)
		}
	}
}

func TestHashTokenAndConstantTimeMatch(t *testing.T) {
	tok := "example-bearer-value-for-testing"
	h := HashToken(tok)
	if len(h) != 64 {
		t.Fatalf("expected 64-char sha256 hex digest, got len=%d", len(h))
	}
	if !ConstantTimeMatchHash(tok, h) {
		t.Fatal("expected matching hash")
	}
	if ConstantTimeMatchHash("wrong-value", h) {
		t.Fatal("expected mismatch for wrong token")
	}
	if ConstantTimeMatchHash(tok, "") {
		t.Fatal("expected false for empty wantHash")
	}
}

func TestValidateServerURLAndFormatURI(t *testing.T) {
	good := []struct {
		in   string
		want string
	}{
		{"https://GRAFT.Example.COM/", "https://graft.example.com"},
		{"https://graft.example.com/sub/", "https://graft.example.com/sub"},
		{"http://127.0.0.1:8080/", "http://127.0.0.1:8080"},
		{"http://localhost:3000", "http://localhost:3000"},
		{"http://[::1]:9090/", "http://[::1]:9090"},
	}
	for _, tc := range good {
		got, err := ValidateServerURL(tc.in)
		if err != nil {
			t.Fatalf("ValidateServerURL(%q) unexpected error: %v", tc.in, err)
		}
		if got != tc.want {
			t.Fatalf("ValidateServerURL(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	bad := []string{
		"",
		"http://example.com",
		"http://10.0.0.1:8080",
		"ftp://graft.example.com",
		"javascript:alert(1)",
		"https://user:pass@graft.example.com",
		"https://graft.example.com?x=1",
		"https://graft.example.com#frag",
		"https://graft.example.com\n",
	}
	for _, raw := range bad {
		if got, err := ValidateServerURL(raw); err == nil {
			t.Fatalf("ValidateServerURL(%q) unexpectedly succeeded with %q", raw, got)
		}
	}

	uri := FormatVerificationURI("https://graft.example.com/", "console/pair", " abcd-2345 ")
	if uri != "https://graft.example.com/console/pair?code=ABCD-2345" {
		t.Fatalf("FormatVerificationURI = %q", uri)
	}
}

func TestParseAPIErrorAndFatalAuth(t *testing.T) {
	errPending := ParseAPIError(http.StatusBadRequest, []byte(`{"error":"authorization_pending","message":"waiting"}`))
	if !errors.Is(errPending, ErrPending) {
		t.Fatalf("expected ErrPending unwrap, got %v", errPending)
	}
	errDesc := ParseAPIError(http.StatusForbidden, []byte(`{"error":"access_denied","error_description":"user declined"}`))
	if !errors.Is(errDesc, ErrDenied) || !strings.Contains(errDesc.Error(), "user declined") {
		t.Fatalf("unexpected errDesc: %v", errDesc)
	}
	errPlain := ParseAPIError(http.StatusUnauthorized, []byte("token revoked"))
	if !IsFatalAuthError(errPlain) {
		t.Fatal("expected 401 to be fatal")
	}
	if !IsFatalAuthError(ParseAPIError(http.StatusForbidden, []byte(`{"error":"account_disabled"}`))) {
		t.Fatal("expected 403 account_disabled to be fatal")
	}
	if IsFatalAuthError(ParseAPIError(http.StatusForbidden, []byte(`{"error":"other_waf_block"}`))) {
		t.Fatal("expected non-account-disabled 403 not to be treated as fatal auth")
	}
	if !IsFatalAuthError(ParseAPIError(http.StatusPaymentRequired, []byte(`{"error":"plan_limit_exceeded"}`))) {
		t.Fatal("expected 402 plan_limit_exceeded to be fatal")
	}
	if IsFatalAuthError(ParseAPIError(http.StatusInternalServerError, []byte(`{"error":"boom"}`))) {
		t.Fatal("expected 500 not to be fatal auth")
	}

	// Non-JSON HTML/proxy error bodies must be bounded cleanly on a UTF-8 boundary.
	bigHTML := "<html>" + strings.Repeat("中", 400) + "</html>"
	errHTML := ParseAPIError(http.StatusBadGateway, []byte(bigHTML))
	if len(errHTML.Message) > maxRawAPIErrorBytes || !strings.HasSuffix(errHTML.Message, "...[truncated]") {
		t.Fatalf("expected truncated non-JSON message <= %d bytes, got len=%d msg=%q", maxRawAPIErrorBytes, len(errHTML.Message), errHTML.Message)
	}
	bigJSON := `{"error":"invalid_request","message":"` + strings.Repeat("x", 4000) + `"}`
	errBigJSON := ParseAPIError(http.StatusBadRequest, []byte(bigJSON))
	if len(errBigJSON.Message) > maxAPIErrorMessageBytes || !strings.HasSuffix(errBigJSON.Message, "...[truncated]") {
		t.Fatalf("expected truncated JSON message <= %d bytes, got len=%d", maxAPIErrorMessageBytes, len(errBigJSON.Message))
	}
	if got := truncateUTF8("abcdef0123456789xyz", 6); got != "abcdef" {
		t.Fatalf("truncateUTF8 small maxBytes = %q (len=%d), want abcdef", got, len(got))
	}
	if got := truncateUTF8("abc", 0); got != "" {
		t.Fatalf("truncateUTF8(0) = %q, want empty", got)
	}
	if got := truncateUTF8("中中中中", 5); got != "中" {
		t.Fatalf("truncateUTF8 multi-byte small maxBytes = %q, want 中", got)
	}
	if got := truncateUTF8("\xed\xa0\x80\xff\xfe", 2); len(got) > 2 || !utf8.ValidString(got) {
		t.Fatalf("truncateUTF8 invalid multi-byte = %q (len=%d)", got, len(got))
	}
	if got := truncateUTF8("ok-\xe4\xb8-"+strings.Repeat("a", 50), 30); len(got) > 30 || !utf8.ValidString(got) {
		t.Fatalf("truncateUTF8 invalid UTF-8 = %q (len=%d)", got, len(got))
	}
	if !utf8.ValidString(errHTML.Message) {
		t.Fatalf("ParseAPIError HTML message invalid UTF-8: %q", errHTML.Message)
	}
	bigCode := `{"error":"` + strings.Repeat("E", 512) + `"}`
	if errCode := ParseAPIError(http.StatusBadRequest, []byte(bigCode)); len(errCode.Code) > 128 {
		t.Fatalf("expected bounded APIError.Code <= 128, got %d", len(errCode.Code))
	}
	if err := NewClient("1").DoJSON(context.Background(), http.MethodPost, "http://example.com/start", "secret", nil, nil); err == nil {
		t.Fatal("expected DoJSON to reject plaintext non-loopback http://")
	}
}

func TestClientStartPollRevokeAndRedirects(t *testing.T) {
	var attempts atomic.Int32
	var gotProto atomic.Value
	var gotAuth atomic.Value
	mux := http.NewServeMux()
	mux.HandleFunc("POST /start", func(w http.ResponseWriter, r *http.Request) {
		gotProto.Store(r.Header.Get("X-Test-Protocol"))
		_ = json.NewEncoder(w).Encode(CodeResponse{
			DeviceCode:      "dc_abc",
			UserCode:        "GRFT-2345",
			VerificationURI: "http://127.0.0.1/console/pair?code=GRFT-2345",
			ExpiresIn:       60,
			Interval:        1,
		})
	})
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, _ *http.Request) {
		n := attempts.Add(1)
		switch n {
		case 1:
			WriteDeviceError(w, ErrPending)
		case 2:
			WriteDeviceError(w, ErrSlowDown)
		default:
			_ = json.NewEncoder(w).Encode(TokenResponse{
				Token:     "tok_test_value",
				TokenType: "Bearer",
				DeviceID:  "agt_0123456789ab",
				UserID:    "usr_0123456789abcdef",
			})
		}
	})
	mux.HandleFunc("POST /revoke", func(w http.ResponseWriter, r *http.Request) {
		gotAuth.Store(r.Header.Get("Authorization"))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	mux.HandleFunc("POST /redirect", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/revoke", http.StatusTemporaryRedirect)
	})

	srv := httptest.NewServer(mux)
	defer srv.Close()

	cli := NewClient("2026-12-21")
	cli.ProtocolHeader = "X-Test-Protocol"
	cli.HTTPClient.Timeout = 5 * time.Second
	ctx := context.Background()

	cr, err := cli.Start(ctx, srv.URL+"/start", map[string]string{"name": "dev"})
	if err != nil || cr.UserCode != "GRFT-2345" {
		t.Fatalf("Start: (%+v, %v)", cr, err)
	}
	if v, _ := gotProto.Load().(string); v != "2026-12-21" {
		t.Fatalf("expected protocol header 2026-12-21, got %q", v)
	}

	fakeClk := clock.NewFake(time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC))
	var pendCalls atomic.Int32
	doneAdv := make(chan struct{})
	go func() {
		defer close(doneAdv)
		for i := 0; i < 2; i++ {
			if err := fakeClk.AwaitWaiters(ctx, 1); err != nil {
				return
			}
			fakeClk.Advance(10 * time.Second)
		}
	}()
	tok, err := cli.Poll(ctx, srv.URL+"/token", cr.DeviceCode, PollOptions{
		Interval:  10 * time.Millisecond,
		ExpiresIn: 60 * time.Second,
		OnPending: func() { pendCalls.Add(1) },
		Clock:     fakeClk,
	})
	<-doneAdv
	if err != nil {
		t.Fatalf("Poll failed: %v", err)
	}
	if tok.DeviceID != "agt_0123456789ab" || pendCalls.Load() != 2 {
		t.Fatalf("unexpected Poll result: tok=%+v pendCalls=%d", tok, pendCalls.Load())
	}

	if err := cli.Revoke(ctx, srv.URL+"/revoke", "tok_test_value"); err != nil {
		t.Fatalf("Revoke failed: %v", err)
	}
	if v, _ := gotAuth.Load().(string); v != "Bearer tok_test_value" {
		t.Fatalf("expected bearer header, got %q", v)
	}

	// Redirects must not be followed.
	err = cli.Revoke(ctx, srv.URL+"/redirect", "tok_test_value")
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusTemporaryRedirect {
		t.Fatalf("expected 307 APIError without following redirect, got %v", err)
	}
}

func TestPollExpirationAndCancel(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, _ *http.Request) {
		WriteDeviceError(w, ErrPending)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	cli := NewClient("")
	_, err := cli.Poll(context.Background(), srv.URL+"/token", "dc_1", PollOptions{
		Interval:  50 * time.Millisecond,
		ExpiresIn: 80 * time.Millisecond,
	})
	if !errors.Is(err, ErrExpired) {
		t.Fatalf("expected ErrExpired, got %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = cli.Poll(ctx, srv.URL+"/token", "dc_1", PollOptions{Interval: time.Second})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
}

func TestWriteDeviceErrorStatuses(t *testing.T) {
	cases := []struct {
		err        error
		wantStatus int
		wantCode   string
	}{
		{ErrPending, http.StatusBadRequest, CodeAuthorizationPending},
		{ErrSlowDown, http.StatusBadRequest, CodeSlowDown},
		{ErrDenied, http.StatusForbidden, CodeAccessDenied},
		{ErrRateLimited, http.StatusTooManyRequests, CodeTemporarilyUnavailable},
		{ErrExpired, http.StatusBadRequest, CodeExpiredToken},
	}
	for _, tc := range cases {
		rr := httptest.NewRecorder()
		WriteDeviceError(rr, tc.err)
		if rr.Code != tc.wantStatus {
			t.Fatalf("status for %v = %d, want %d", tc.err, rr.Code, tc.wantStatus)
		}
		var env map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &env); err != nil {
			t.Fatalf("decode body: %v", err)
		}
		if env["error"] != tc.wantCode {
			t.Fatalf("error code for %v = %v, want %q", tc.err, env["error"], tc.wantCode)
		}
	}
}
