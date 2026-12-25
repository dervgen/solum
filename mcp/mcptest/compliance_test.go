package mcptest_test

import (
	"context"
	"encoding/json"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dervgen/solum/mcp"
	"github.com/dervgen/solum/mcp/client"
	"github.com/dervgen/solum/mcp/mcptest"
)

type staticTokenValidator map[string]mcp.Principal

func (v staticTokenValidator) ValidateToken(_ context.Context, rawToken string) (mcp.Principal, error) {
	if p, ok := v[rawToken]; ok {
		return p, nil
	}
	return mcp.Principal{}, mcp.ErrUnauthorized
}

func TestComplianceSuiteAndFederationAndListChanged(t *testing.T) {
	validator := staticTokenValidator{
		"tok-alice": {Subject: "alice", Scopes: []string{"mcp:tools:read", "mcp:tools:write"}},
		"tok-bob":   {Subject: "bob", Scopes: []string{"mcp:tools:read"}},
	}

	// 1. Upstream Remote MCP mock server (simulates ForgeKit)
	upstream := mcptest.NewMockServer(
		[]mcp.Tool{{Name: "forge_inspect_document", Description: "Inspect 3D scene"}},
		validator,
		true,
	)
	defer upstream.Close()

	// Run full public protocol compliance suite against upstream
	mcptest.RunComplianceSuite(t, upstream.EndpointURL(), mcptest.ComplianceOptions{
		BearerToken:      "tok-alice",
		OtherTenantToken: "tok-bob",
		ProtocolVersion:  mcp.ProtocolVersion20260126,
		RequireAuth:      true,
		ExpectToolName:   "forge_inspect_document",
	})

	// 2. Client connects directly and watches live notifications/tools/list_changed
	upClient, err := client.NewHTTPClient(client.HTTPOptions{
		EndpointURL:       upstream.EndpointURL(),
		BearerToken:       "tok-alice",
		AllowLoopbackHTTP: true,
		MaxTools:          64,
	})
	if err != nil {
		t.Fatalf("NewHTTPClient: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	tools, err := upClient.ListTools(ctx)
	if err != nil || len(tools) != 1 || tools[0].Name != "forge_inspect_document" {
		t.Fatalf("initial ListTools failed: tools=%+v err=%v", tools, err)
	}

	var refreshed atomic.Int32
	watchCtx, watchCancel := context.WithCancel(ctx)
	defer watchCancel()
	doneWatch := make(chan struct{})
	go func() {
		defer close(doneWatch)
		_ = upClient.WatchNotifications(watchCtx, func(updated []mcp.Tool) {
			if len(updated) == 2 {
				refreshed.Add(1)
				watchCancel()
			}
		})
	}()

	time.Sleep(100 * time.Millisecond)
	upstream.SetTools([]mcp.Tool{
		{Name: "forge_inspect_document", Description: "Inspect 3D scene"},
		{Name: "mesh_extrude", Description: "Extrude polygon"},
	})
	select {
	case <-doneWatch:
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for notifications/tools/list_changed refresh")
	}
	if refreshed.Load() != 1 {
		t.Fatalf("expected 1 tools/list_changed callback, got %d", refreshed.Load())
	}

	// 3. CompositeDispatcher federates local tool + upstream Remote MCP with TokenExchanger
	localDisp := mcp.DispatcherFunc(func(_ context.Context, _ mcp.CallContext, req mcp.RPCRequest) (any, *mcp.RPCError) {
		switch req.Method {
		case "tools/list":
			return map[string]any{"tools": []mcp.Tool{{Name: "local_status", Description: "Local agent status"}}}, nil
		case "tools/call":
			return mcp.ToolResult{Content: []mcp.ContentBlock{{Type: "text", Text: "local-ok"}}}, nil
		default:
			return nil, &mcp.RPCError{Code: -32601, Message: "unsupported"}
		}
	})

	fedClient, err := client.NewHTTPClient(client.HTTPOptions{
		EndpointURL:       upstream.EndpointURL(),
		AllowLoopbackHTTP: true,
	})
	if err != nil {
		t.Fatalf("NewHTTPClient fed: %v", err)
	}

	composite := mcp.NewCompositeDispatcher(mcp.CompositeConfig{
		Local:    localDisp,
		MaxTools: 64,
		Upstreams: []mcp.UpstreamBackend{{
			Name:       "forgekit",
			ToolPrefix: "forgekit.",
			Caller:     fedClient,
			TokenExchanger: func(_ context.Context, _ string, p mcp.Principal) (string, error) {
				if p.Subject == "bob" {
					return "tok-bob", nil
				}
				return "tok-alice", nil
			},
		}},
	})

	callCtx := mcp.CallContext{Principal: mcp.Principal{Subject: "alice", Scopes: []string{"mcp:tools:read"}}}
	mergedRes, rpcErr := composite.HandleRPC(ctx, callCtx, mcp.RPCRequest{JSONRPC: "2.0", ID: 1, Method: "tools/list"})
	if rpcErr != nil {
		t.Fatalf("composite tools/list error: %+v", rpcErr)
	}
	raw, _ := json.Marshal(mergedRes)
	var listOut struct {
		Tools []mcp.Tool `json:"tools"`
	}
	_ = json.Unmarshal(raw, &listOut)
	if len(listOut.Tools) != 3 {
		t.Fatalf("expected 3 merged tools (1 local + 2 upstream), got %d: %+v", len(listOut.Tools), listOut.Tools)
	}

	// Verify multi-tenant isolation: Bob sharing the same CompositeDispatcher & fedClient
	// must establish an isolated upstream session rather than colliding with Alice's session (W2-R1).
	bobCtx := mcp.CallContext{Principal: mcp.Principal{Subject: "bob", Scopes: []string{"mcp:tools:read"}}}
	if _, bobErr := composite.HandleRPC(ctx, bobCtx, mcp.RPCRequest{JSONRPC: "2.0", ID: 10, Method: "tools/list"}); bobErr != nil {
		t.Fatalf("bob multi-tenant tools/list failed: %+v", bobErr)
	}

	// Route prefixed call to upstream
	callParams, _ := json.Marshal(map[string]any{"name": "forgekit.mesh_extrude", "arguments": map[string]any{}})
	callRes, rpcErr := composite.HandleRPC(ctx, callCtx, mcp.RPCRequest{JSONRPC: "2.0", ID: 2, Method: "tools/call", Params: callParams})
	if rpcErr != nil {
		t.Fatalf("composite upstream tools/call error: %+v", rpcErr)
	}
	resJSON, _ := json.Marshal(callRes)
	if len(resJSON) == 0 {
		t.Fatalf("expected non-empty upstream call result")
	}

	// Verify stale route eviction when upstream deactivates a tool (W2-R2)
	upstream.SetTools([]mcp.Tool{{Name: "forge_inspect_document", Description: "Inspect 3D scene"}})
	mergedAfter, rpcErr := composite.HandleRPC(ctx, callCtx, mcp.RPCRequest{JSONRPC: "2.0", ID: 11, Method: "tools/list"})
	if rpcErr != nil {
		t.Fatalf("composite tools/list after deactivation: %+v", rpcErr)
	}
	rawAfter, _ := json.Marshal(mergedAfter)
	var afterOut struct {
		Tools []mcp.Tool `json:"tools"`
	}
	_ = json.Unmarshal(rawAfter, &afterOut)
	if len(afterOut.Tools) != 2 {
		t.Fatalf("expected 2 merged tools after deactivation, got %d: %+v", len(afterOut.Tools), afterOut.Tools)
	}

	_ = upClient.Close(ctx)
	_ = fedClient.Close(ctx)
}
