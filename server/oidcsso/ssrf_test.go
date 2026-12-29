package oidcsso_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/dervgen/solum/core/netguard"
	"github.com/dervgen/solum/server/oidcsso"
)

func TestClient_NEG36907_BlocksCloudMetadataSSRFInDefaultClientAndDiscovery(t *testing.T) {
	ctx := context.Background()

	// 1. Default HTTPClient must block direct cloud metadata issuer fetches via netguard.ErrBlocked.
	directClient, err := oidcsso.NewClient(oidcsso.Config{
		IssuerURL:         "https://169.254.169.254",
		ClientID:          "client-1",
		RedirectURL:       "http://127.0.0.1:8080/callback",
		AllowEphemeralKey: true,
	})
	if err != nil {
		t.Fatalf("NewClient direct metadata: %v", err)
	}
	defer directClient.Close()

	if _, err := directClient.Discovery(ctx); !errors.Is(err, netguard.ErrBlocked) {
		t.Fatalf("expected direct metadata Discovery to fail with netguard.ErrBlocked, got %v", err)
	}

	// 2. Discovery-returned jwks_uri, token_endpoint, and userinfo_endpoint pointing to 169.254.169.254 must fail closed.
	cases := []struct {
		name     string
		override func(base string, doc map[string]string)
	}{
		{
			name: "jwks_uri_http_metadata",
			override: func(_ string, doc map[string]string) {
				doc["jwks_uri"] = "http://169.254.169.254/latest/meta-data/jwks.json"
			},
		},
		{
			name: "jwks_uri_https_metadata",
			override: func(_ string, doc map[string]string) {
				doc["jwks_uri"] = "https://169.254.169.254/jwks.json"
			},
		},
		{
			name: "token_endpoint_metadata",
			override: func(_ string, doc map[string]string) {
				doc["token_endpoint"] = "https://169.254.169.254/oauth/token"
			},
		},
		{
			name: "userinfo_endpoint_metadata",
			override: func(_ string, doc map[string]string) {
				doc["userinfo_endpoint"] = "https://169.254.169.254/oauth/userinfo"
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var srv *httptest.Server
			srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/.well-known/openid-configuration" {
					http.NotFound(w, r)
					return
				}
				doc := map[string]string{
					"issuer":                 srv.URL,
					"authorization_endpoint": srv.URL + "/oauth/authorize",
					"token_endpoint":         srv.URL + "/oauth/token",
					"jwks_uri":               srv.URL + "/.well-known/jwks.json",
					"userinfo_endpoint":      srv.URL + "/oauth/userinfo",
				}
				tc.override(srv.URL, doc)
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(doc)
			}))
			defer srv.Close()

			c, err := oidcsso.NewClient(oidcsso.Config{
				IssuerURL:         srv.URL,
				ClientID:          "client-1",
				RedirectURL:       "http://127.0.0.1:8080/callback",
				AllowEphemeralKey: true,
			})
			if err != nil {
				t.Fatalf("NewClient(%s): %v", tc.name, err)
			}
			defer c.Close()

			_, err = c.Discovery(ctx)
			if !errors.Is(err, netguard.ErrBlocked) {
				t.Fatalf("%s: expected netguard.ErrBlocked, got %v", tc.name, err)
			}
			if !errors.Is(err, oidcsso.ErrInvalidConfig) {
				t.Fatalf("%s: expected ErrInvalidConfig, got %v", tc.name, err)
			}
		})
	}
}
