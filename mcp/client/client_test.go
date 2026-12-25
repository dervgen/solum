package client

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/dervgen/solum/mcp"
)

func TestHTTPClientValidationAndProtectedResourceDiscovery(t *testing.T) {
	if _, err := NewHTTPClient(HTTPOptions{EndpointURL: ""}); err == nil {
		t.Fatalf("expected error on empty endpoint")
	}
	if _, err := NewHTTPClient(HTTPOptions{EndpointURL: "http://example.com/mcp"}); err == nil {
		t.Fatalf("expected error on non-loopback plain http")
	}
	if _, err := NewHTTPClient(HTTPOptions{EndpointURL: "http://127.0.0.1:8080/mcp", AllowLoopbackHTTP: true}); err != nil {
		t.Fatalf("expected loopback http allowed: %v", err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/oauth-protected-resource" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(mcp.ProtectedResourceMetadata{
			Resource:               "https://mcp.example.com/mcp",
			AuthorizationServers:   []string{"https://auth.example.com"},
			ScopesSupported:        []string{"mcp:tools:read"},
			BearerMethodsSupported: []string{"header"},
		})
	}))
	defer srv.Close()

	meta, err := DiscoverProtectedResource(context.Background(), srv.Client(), srv.URL+"/mcp", true)
	if err != nil {
		t.Fatalf("DiscoverProtectedResource: %v", err)
	}
	if meta.Resource != "https://mcp.example.com/mcp" || len(meta.AuthorizationServers) != 1 {
		t.Fatalf("unexpected protected resource metadata: %+v", meta)
	}
}
