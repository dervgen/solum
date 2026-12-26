package contract_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/dervgen/solum/testkit/contract"
	"github.com/dervgen/solum/testkit/jwt"
)

func TestBaselineAndAuthSecuritySuites(t *testing.T) {
	t.Parallel()
	oidc := jwt.NewFakeOIDC(t)
	validTok := oidc.MintRS256(t, jwt.TokenOptions{Subject: "alice", Scopes: []string{"api:read"}})
	lowScopeTok := oidc.MintRS256(t, jwt.TokenOptions{Subject: "bob", Scopes: []string{"other"}})

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("go_goroutines 12\n"))
	})
	mux.HandleFunc("GET /api/v1/items", func(w http.ResponseWriter, r *http.Request) {
		switch r.Header.Get("Authorization") {
		case "Bearer " + validTok:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"items":[]}`))
		case "Bearer " + lowScopeTok:
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":{"code":"FORBIDDEN","message":"insufficient scope"}}`))
		default:
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":{"code":"UNAUTHORIZED","message":"invalid token"}}`))
		}
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"error":{"code":"NOT_FOUND","message":"endpoint not found"}}`))
	})

	srv := httptest.NewServer(mux)
	defer srv.Close()

	contract.RunHTTPBaselineSuite(t, contract.HTTPBaselineConfig{
		BaseURL:           srv.URL,
		CheckMetrics:      true,
		CheckJSONNotFound: true,
	})

	contract.RunAuthSecuritySuite(t, contract.AuthSecurityConfig{
		BaseURL:             srv.URL,
		ValidToken:          validTok,
		ExpiredToken:        oidc.MintExpired(t, jwt.TokenOptions{Subject: "alice"}),
		AlgNoneToken:        oidc.MintAlgNone(t, jwt.TokenOptions{Subject: "alice"}),
		HS256DowngradeToken: oidc.MintHS256(t, "secret", jwt.TokenOptions{Subject: "alice"}),
		InsufficientScope:   lowScopeTok,
		ProtectedEndpoints:  []contract.Endpoint{{Method: http.MethodGet, Path: "/api/v1/items"}},
	})
}
