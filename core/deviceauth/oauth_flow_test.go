package deviceauth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dervgen/solum/core/internal/testutil"
)

func TestDeviceAuth_FlowAndCache(t *testing.T) {
	baseG := runtime.NumGoroutine()
	defer testutil.VerifyNoGoroutineLeaks(t, baseG)

	var pollCount atomic.Int32
	var mode atomic.Value
	mode.Store("ok")

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/oauth/device/code":
			_ = r.ParseForm()
			if r.Form.Get("client_id") != "dervgen-cli" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(DeviceAuthorization{
				DeviceCode:              "dev-code-123",
				UserCode:                "ABCD-EFGH",
				VerificationURI:         "https://passport.dervgen.com/device",
				VerificationURIComplete: "https://passport.dervgen.com/device?user_code=ABCD-EFGH",
				ExpiresIn:               600,
				Interval:                1,
			})
		case "/oauth/device/token":
			modeVal, _ := mode.Load().(string)
			switch modeVal {
			case "denied":
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error":"access_denied","error_description":"user denied"}`))
				return
			case "expired":
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error":"expired_token","error_description":"expired"}`))
				return
			}
			if pollCount.Add(1) == 1 {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error":"authorization_pending"}`))
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  "rs256.jwt.one",
				"refresh_token": "ref-1",
				"token_type":    "Bearer",
				"expires_in":    3600,
			})
		case "/oauth/token":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  "rs256.jwt.two",
				"refresh_token": "ref-2",
				"token_type":    "Bearer",
				"expires_in":    3600,
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	cachePath := filepath.Join(t.TempDir(), "creds.json")
	client, err := NewOAuthClient(OAuthConfig{
		HTTPClient: srv.Client(),
		IssuerURL:  srv.URL,
		ClientID:   "dervgen-cli",
		CachePath:  cachePath,
		Scopes:     []string{"openid", "services.foundry"},
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	prompted := false
	tok, err := client.Login(context.Background(), func(auth *DeviceAuthorization) {
		prompted = true
		if auth.UserCode != "ABCD-EFGH" {
			t.Errorf("unexpected UserCode: %q", auth.UserCode)
		}
	})
	if err != nil {
		t.Fatalf("Login: %v", err)
	}
	if !prompted || tok.AccessToken != "rs256.jwt.one" {
		t.Fatalf("unexpected Login result: prompted=%v tok=%+v", prompted, tok)
	}

	// Second Login should load from cache without prompting.
	prompted2 := false
	tok2, err := client.Login(context.Background(), func(*DeviceAuthorization) {
		prompted2 = true
	})
	if err != nil || prompted2 || tok2.AccessToken != "rs256.jwt.one" {
		t.Fatalf("cached Login failed: prompted=%v err=%v tok=%+v", prompted2, err, tok2)
	}

	// Force expired cached token -> should refresh seamlessly.
	tok2.ObtainedAt = time.Now().UTC().Add(-2 * time.Hour)
	if err := SaveToken(cachePath, tok2); err != nil {
		t.Fatalf("SaveToken: %v", err)
	}
	tok3, err := client.Login(context.Background(), nil)
	if err != nil || tok3.AccessToken != "rs256.jwt.two" {
		t.Fatalf("refresh Login failed: err=%v tok=%+v", err, tok3)
	}

	// Verify denied/expired sentinel errors.
	mode.Store("denied")
	if _, err := client.Poll(context.Background(), &DeviceAuthorization{DeviceCode: "x", Interval: 1}); !errors.Is(err, ErrOAuthAccessDenied) {
		t.Fatalf("expected ErrOAuthAccessDenied, got %v", err)
	}
	mode.Store("expired")
	if _, err := client.Poll(context.Background(), &DeviceAuthorization{DeviceCode: "x", Interval: 1}); !errors.Is(err, ErrOAuthExpiredToken) {
		t.Fatalf("expected ErrOAuthExpiredToken, got %v", err)
	}
}
