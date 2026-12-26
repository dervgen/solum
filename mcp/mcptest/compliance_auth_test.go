package mcptest_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dervgen/solum/mcp/mcptest"
)

func TestRunComplianceSuite_MetadataForbiddenScopeAndAuthOnly(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/oauth-protected-resource", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"resource":"https://mcp.example.test/mcp","authorization_servers":["https://auth.example.test"]}`))
	})
	mux.HandleFunc("/mcp", func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		if auth == "" {
			w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="/.well-known/oauth-protected-resource"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if strings.TrimPrefix(auth, "Bearer ") == "forbidden-admin-token" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	})

	srv := httptest.NewServer(mux)
	defer srv.Close()

	// Auth-only compliance mode: verifies RFC 9728 metadata, 401 + WWW-Authenticate
	// without bearer token, and 403 rejection on ForbiddenScopeToken without
	// requiring a valid BearerToken for subsequent RPC calls.
	mcptest.RunComplianceSuite(t, srv.URL+"/mcp", mcptest.ComplianceOptions{
		MetadataURL:         srv.URL + "/.well-known/oauth-protected-resource",
		ForbiddenScopeToken: "forbidden-admin-token",
		RequireAuth:         true,
	})
}
