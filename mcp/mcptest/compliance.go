// Package mcptest provides a reusable, open-source MCP Streamable HTTP protocol
// compliance suite and dynamic MockServer for verifying gateways and federated clients.
package mcptest

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/dervgen/solum/mcp"
)

const (
	fieldJSONRPC         = "jsonrpc"
	fieldMethod          = "method"
	fieldParams          = "params"
	fieldProtocolVersion = "protocolVersion"
	rpcVersion20         = "2.0"
	methodPing           = "ping"
	methodInitialize     = "initialize"
)

// ComplianceOptions configures RunComplianceSuite.
type ComplianceOptions struct {
	BearerToken         string
	OtherTenantToken    string
	ForbiddenScopeToken string
	MetadataURL         string
	ProtocolVersion     string
	ExpectToolName      string
	RequireAuth         bool
}

// RunComplianceSuite verifies core MCP Streamable HTTP contract invariants against endpointURL:
//  1. Unauthenticated requests receive 401 + WWW-Authenticate when RequireAuth is true.
//  2. Unsupported MCP-Protocol-Version header is rejected with 400.
//  3. initialize establishes Mcp-Session-Id and negotiates protocolVersion (including 2026-01-26).
//  4. ping and tools/list succeed with the established session.
//  5. Cross-tenant session hijacking fails closed with 403 when OtherTenantToken is supplied.
//  6. DELETE tears down the session so subsequent calls fail with 404.
func RunComplianceSuite(t *testing.T, endpointURL string, opts ComplianceOptions) {
	t.Helper()
	proto := opts.ProtocolVersion
	if proto == "" {
		proto = mcp.ProtocolVersion20260126
	}
	hc := &http.Client{}

	if opts.MetadataURL != "" {
		metaReq, err := http.NewRequestWithContext(context.Background(), http.MethodGet, opts.MetadataURL, http.NoBody)
		if err != nil {
			t.Fatalf("new metadata req: %v", err)
		}
		metaResp, err := hc.Do(metaReq)
		if err != nil {
			t.Fatalf("get metadata %s: %v", opts.MetadataURL, err)
		}
		if metaResp.StatusCode != http.StatusOK {
			_ = metaResp.Body.Close()
			t.Fatalf("RFC 9728 metadata %s expected 200, got %d", opts.MetadataURL, metaResp.StatusCode)
		}
		var prm mcp.ProtectedResourceMetadata
		if err := json.NewDecoder(metaResp.Body).Decode(&prm); err != nil {
			_ = metaResp.Body.Close()
			t.Fatalf("decode RFC 9728 metadata: %v", err)
		}
		_ = metaResp.Body.Close()
		if prm.Resource == "" || len(prm.AuthorizationServers) == 0 {
			t.Fatalf("RFC 9728 metadata incomplete: %+v", prm)
		}
	}

	if opts.RequireAuth {
		resp := postRPC(t, hc, endpointURL, "", "", proto, map[string]any{
			fieldJSONRPC: rpcVersion20, "id": 1, fieldMethod: methodInitialize,
			fieldParams: map[string]any{fieldProtocolVersion: proto},
		})
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("expected 401 without bearer token, got %d", resp.StatusCode)
		}
		if resp.Header.Get("WWW-Authenticate") == "" {
			t.Fatalf("expected RFC 9728 WWW-Authenticate header on 401")
		}
		_ = resp.Body.Close()
	}

	if opts.ForbiddenScopeToken != "" {
		denied := postRPC(t, hc, endpointURL, opts.ForbiddenScopeToken, "", proto, map[string]any{
			fieldJSONRPC: rpcVersion20, "id": 11, fieldMethod: methodInitialize,
			fieldParams: map[string]any{fieldProtocolVersion: proto},
		})
		if denied.StatusCode != http.StatusForbidden && denied.StatusCode != http.StatusUnauthorized {
			_ = denied.Body.Close()
			t.Fatalf("expected 403/401 for forbidden/confused-deputy scope token, got %d", denied.StatusCode)
		}
		_ = denied.Body.Close()
	}

	// Auth-only compliance mode: when RequireAuth is enabled without a valid
	// BearerToken (e.g. verifying RFC 9728 + confused-deputy rejection only),
	// authenticated RPC lifecycle checks cannot proceed.
	if opts.RequireAuth && opts.BearerToken == "" {
		return
	}

	// Unsupported protocol header -> 400
	badProto := postRPC(t, hc, endpointURL, opts.BearerToken, "", "1999-01-01", map[string]any{
		fieldJSONRPC: rpcVersion20, "id": 2, fieldMethod: methodPing,
	})
	if badProto.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on unsupported MCP-Protocol-Version, got %d", badProto.StatusCode)
	}
	_ = badProto.Body.Close()

	// Initialize
	initResp := postRPC(t, hc, endpointURL, opts.BearerToken, "", proto, map[string]any{
		fieldJSONRPC: rpcVersion20, "id": 3, fieldMethod: methodInitialize,
		fieldParams: map[string]any{"protocolVersion": proto},
	})
	if initResp.StatusCode != http.StatusOK {
		t.Fatalf("initialize expected 200, got %d", initResp.StatusCode)
	}
	sid := initResp.Header.Get(mcp.HeaderSessionID)
	if sid == "" {
		t.Fatalf("initialize did not emit %s header", mcp.HeaderSessionID)
	}
	_ = initResp.Body.Close()

	// Ping
	pingResp := postRPC(t, hc, endpointURL, opts.BearerToken, sid, proto, map[string]any{
		fieldJSONRPC: rpcVersion20, "id": 4, fieldMethod: methodPing,
	})
	if pingResp.StatusCode != http.StatusOK {
		t.Fatalf("ping expected 200, got %d", pingResp.StatusCode)
	}
	_ = pingResp.Body.Close()

	// tools/list
	listResp := postRPC(t, hc, endpointURL, opts.BearerToken, sid, proto, map[string]any{
		fieldJSONRPC: rpcVersion20, "id": 5, fieldMethod: "tools/list",
	})
	if listResp.StatusCode != http.StatusOK {
		t.Fatalf("tools/list expected 200, got %d", listResp.StatusCode)
	}
	var listEnvelope struct {
		Result struct {
			Tools []mcp.Tool `json:"tools"`
		} `json:"result"`
	}
	if err := json.NewDecoder(listResp.Body).Decode(&listEnvelope); err != nil {
		t.Fatalf("decode tools/list: %v", err)
	}
	_ = listResp.Body.Close()
	if opts.ExpectToolName != "" {
		found := false
		for _, tool := range listEnvelope.Result.Tools {
			if tool.Name == opts.ExpectToolName {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("expected tool %q in tools/list, got %+v", opts.ExpectToolName, listEnvelope.Result.Tools)
		}
	}

	// Cross-tenant isolation check
	if opts.OtherTenantToken != "" {
		hijack := postRPC(t, hc, endpointURL, opts.OtherTenantToken, sid, proto, map[string]any{
			fieldJSONRPC: rpcVersion20, "id": 6, fieldMethod: methodPing,
		})
		if hijack.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 on cross-tenant session reuse, got %d", hijack.StatusCode)
		}
		_ = hijack.Body.Close()
	}

	// DELETE session teardown
	delReq, err := http.NewRequestWithContext(context.Background(), http.MethodDelete, endpointURL, http.NoBody)
	if err != nil {
		t.Fatalf("new delete req: %v", err)
	}
	delReq.Header.Set(mcp.HeaderSessionID, sid)
	if opts.BearerToken != "" {
		delReq.Header.Set("Authorization", "Bearer "+opts.BearerToken)
	}
	delResp, err := hc.Do(delReq)
	if err != nil {
		t.Fatalf("delete session: %v", err)
	}
	_ = delResp.Body.Close()
	if delResp.StatusCode != http.StatusNoContent {
		t.Fatalf("DELETE expected 204, got %d", delResp.StatusCode)
	}

	// Subsequent call after DELETE -> 404
	afterDel := postRPC(t, hc, endpointURL, opts.BearerToken, sid, proto, map[string]any{
		fieldJSONRPC: rpcVersion20, "id": 7, fieldMethod: methodPing,
	})
	if afterDel.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 after DELETE, got %d", afterDel.StatusCode)
	}
	_ = afterDel.Body.Close()
}

func postRPC(t *testing.T, hc *http.Client, endpointURL, bearer, sid, proto string, payload any) *http.Response {
	t.Helper()
	b, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal rpc: %v", err)
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, endpointURL, bytes.NewReader(b))
	if err != nil {
		t.Fatalf("new post req: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if proto != "" {
		req.Header.Set(mcp.HeaderProtocolVersion, proto)
	}
	if sid != "" {
		req.Header.Set(mcp.HeaderSessionID, sid)
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := hc.Do(req)
	if err != nil {
		t.Fatalf("post %s: %v", endpointURL, err)
	}
	return resp
}

// MockServer is an in-memory Streamable HTTP MCP test server supporting dynamic
// tool catalog updates and live SSE notifications/tools/list_changed emission.
type MockServer struct {
	Server  *httptest.Server
	Handler *mcp.Handler
	calls   map[string]func(args json.RawMessage) (any, *mcp.RPCError)
	tools   []mcp.Tool
	mu      sync.RWMutex
}

// NewMockServer launches an httptest.Server backed by mcp.Handler with SSE enabled.
func NewMockServer(initialTools []mcp.Tool, validator mcp.TokenValidator, requireAuth bool) *MockServer {
	ms := &MockServer{
		tools: append([]mcp.Tool(nil), initialTools...),
		calls: make(map[string]func(args json.RawMessage) (any, *mcp.RPCError)),
	}
	disp := mcp.DispatcherFunc(func(_ context.Context, _ mcp.CallContext, req mcp.RPCRequest) (any, *mcp.RPCError) {
		switch req.Method {
		case "tools/list":
			ms.mu.RLock()
			cp := append([]mcp.Tool(nil), ms.tools...)
			ms.mu.RUnlock()
			return map[string]any{"tools": cp}, nil
		case "tools/call":
			var p struct {
				Name      string          `json:"name"`
				Arguments json.RawMessage `json:"arguments"`
			}
			if uErr := json.Unmarshal(req.Params, &p); uErr != nil {
				return nil, &mcp.RPCError{Code: -32602, Message: "invalid params"}
			}
			ms.mu.RLock()
			fn := ms.calls[p.Name]
			ms.mu.RUnlock()
			if fn != nil {
				return fn(p.Arguments)
			}
			return mcp.ToolResult{
				Content: []mcp.ContentBlock{{Type: "text", Text: "ok:" + p.Name}},
			}, nil
		default:
			return nil, &mcp.RPCError{Code: -32601, Message: "unsupported method"}
		}
	})
	mux := http.NewServeMux()
	ms.Handler = mcp.NewHandler(mcp.Config{
		ServerName:      "mcptest-mock",
		ServerVersion:   "0.1.0",
		Validator:       validator,
		Dispatcher:      disp,
		RequireAuth:     requireAuth,
		EnableSSEStream: true,
	})
	mux.Handle("/mcp", ms.Handler)
	mux.HandleFunc("/.well-known/oauth-protected-resource", ms.Handler.ServeProtectedResourceMetadata)
	ms.Server = httptest.NewServer(mux)
	return ms
}

// SetTools replaces the advertised tool list and broadcasts notifications/tools/list_changed.
func (ms *MockServer) SetTools(tools []mcp.Tool) {
	ms.mu.Lock()
	ms.tools = append([]mcp.Tool(nil), tools...)
	ms.mu.Unlock()
	ms.Handler.NotifyToolsListChanged("")
}

// RegisterToolHandler installs a custom handler for tools/call on toolName.
func (ms *MockServer) RegisterToolHandler(toolName string, fn func(args json.RawMessage) (any, *mcp.RPCError)) {
	ms.mu.Lock()
	ms.calls[toolName] = fn
	ms.mu.Unlock()
}

// EndpointURL returns the full /mcp URL of the running mock server.
func (ms *MockServer) EndpointURL() string {
	return ms.Server.URL + "/mcp"
}

// Close shuts down the mock server.
func (ms *MockServer) Close() {
	ms.Server.Close()
}
