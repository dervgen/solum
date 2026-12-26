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

func TestHTTPClient_NEG34002_TenantCacheIsolationSSEAnd404Eviction(t *testing.T) {
	var initCount int
	var callAttempt int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req mcp.RPCRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		tok := r.Header.Get("Authorization")
		switch req.Method {
		case "initialize":
			initCount++
			w.Header().Set(mcp.HeaderSessionID, "sid-"+tok)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(mcp.RPCResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Result:  map[string]any{"protocolVersion": mcp.ProtocolVersion20260126},
			})
		case "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
		case "tools/list":
			// Return SSE-on-POST for tenant-a and standard JSON for tenant-b.
			if tok == "Bearer tok-a" {
				w.Header().Set("Content-Type", "text/event-stream")
				_, _ = w.Write([]byte("event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"tools\":[{\"name\":\"tool_a\"}]}}\n\n"))
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(mcp.RPCResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Result:  map[string]any{"tools": []mcp.Tool{{Name: "tool_b"}}},
			})
		case "tools/call":
			callAttempt++
			if callAttempt == 1 {
				// Simulate server-side session eviction (HTTP 404).
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(`{"error":"session_not_found"}`))
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(mcp.RPCResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Result:  map[string]any{"ok": true, "attempt": callAttempt},
			})
		}
	}))
	defer srv.Close()

	cli, err := NewHTTPClient(HTTPOptions{
		EndpointURL:       srv.URL + "/mcp",
		AllowLoopbackHTTP: true,
	})
	if err != nil {
		t.Fatalf("NewHTTPClient: %v", err)
	}

	// 1. SSE-on-POST parsing + per-tenant cachedTools isolation.
	toolsA, err := cli.ListToolsWithToken(context.Background(), "tok-a")
	if err != nil || len(toolsA) != 1 || toolsA[0].Name != "tool_a" {
		t.Fatalf("tenant A SSE tools/list failed: tools=%+v err=%v", toolsA, err)
	}
	toolsB, err := cli.ListToolsWithToken(context.Background(), "tok-b")
	if err != nil || len(toolsB) != 1 || toolsB[0].Name != "tool_b" {
		t.Fatalf("tenant B JSON tools/list failed: tools=%+v err=%v", toolsB, err)
	}
	cachedA, okA := cli.CachedToolsForToken("tok-a")
	cachedB, okB := cli.CachedToolsForToken("tok-b")
	if !okA || len(cachedA) != 1 || cachedA[0].Name != "tool_a" {
		t.Fatalf("tenant A cache polluted: %+v ok=%v", cachedA, okA)
	}
	if !okB || len(cachedB) != 1 || cachedB[0].Name != "tool_b" {
		t.Fatalf("tenant B cache polluted: %+v ok=%v", cachedB, okB)
	}

	// 2. HTTP 404 evicts stale session and transparently re-initializes + succeeds on retry.
	res, rpcErr := cli.CallToolWithToken(context.Background(), "tok-a", "tool_a", json.RawMessage(`{}`))
	if rpcErr != nil || res == nil {
		t.Fatalf("expected 404 eviction + retry to succeed, got res=%v rpcErr=%v", res, rpcErr)
	}
	if initCount < 3 {
		t.Fatalf("expected re-initialize after 404 eviction, initCount=%d", initCount)
	}
}
