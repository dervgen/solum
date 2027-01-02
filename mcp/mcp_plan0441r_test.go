package mcp

import (
	"context"
	"encoding/json"
	"sync/atomic"
	"testing"
	"time"
)

type plan0441rUpstreamCaller struct {
	tools []Tool
}

func (s *plan0441rUpstreamCaller) ListToolsWithToken(_ context.Context, _ string) ([]Tool, error) {
	return s.tools, nil
}

func (s *plan0441rUpstreamCaller) CallToolWithToken(_ context.Context, _, toolName string, _ json.RawMessage) (any, *RPCError) {
	return map[string]any{"called": toolName}, nil
}

func TestCompositeDispatcher_PrefixRoutingCannotBypassGlobalMaxTools(t *testing.T) {
	t.Parallel()

	upstream := &plan0441rUpstreamCaller{
		tools: []Tool{
			{Name: "allowed_tool"},
			{Name: "blocked_tool"},
		},
	}
	cd := NewCompositeDispatcher(CompositeConfig{
		Upstreams: []UpstreamBackend{
			{
				Name:       "svc-a",
				ToolPrefix: "svca.",
				Caller:     upstream,
				MaxTools:   0, // unlimited per-backend; relies on global MaxTools
			},
		},
		MaxTools: 1,
	})

	call := CallContext{Principal: Principal{Subject: "user-1"}}
	// Call the 2nd tool directly BEFORE tools/list warmup; must warm up bounded catalog and reject!
	params, _ := json.Marshal(map[string]any{"name": "svca.blocked_tool", "arguments": map[string]any{}})
	_, rpcErr := cd.HandleRPC(context.Background(), call, RPCRequest{
		JSONRPC: "2.0",
		ID:      1,
		Method:  "tools/call",
		Params:  params,
	})
	if rpcErr == nil {
		t.Fatal("expected global MaxTools=1 to block direct prefix call to 2nd upstream tool")
	}

	// 1st tool within global cap must succeed.
	paramsOK, _ := json.Marshal(map[string]any{"name": "svca.allowed_tool", "arguments": map[string]any{}})
	res, rpcErr := cd.HandleRPC(context.Background(), call, RPCRequest{
		JSONRPC: "2.0",
		ID:      2,
		Method:  "tools/call",
		Params:  paramsOK,
	})
	if rpcErr != nil {
		t.Fatalf("expected 1st tool within global MaxTools to succeed, got %+v", rpcErr)
	}
	if res == nil {
		t.Fatal("expected non-nil tool call result")
	}
}

func TestSessionStore_AddOnEvictPreservesCallerHookAndJobRetentionClamps(t *testing.T) {
	t.Parallel()

	var callerEvicted atomic.Int32
	sessions := NewSessionStoreWithOptions(time.Minute, 1, time.Now)
	sessions.SetOnEvict(func(_, _ string) {
		callerEvicted.Add(1)
	})

	_ = NewHandler(Config{
		ResourceURI: "https://mcp.example.com/mcp",
		Sessions:    sessions,
		Dispatcher:  NewCompositeDispatcher(CompositeConfig{}),
	})

	if _, err := sessions.Create("tenant-a", "2025-03-26", nil); err != nil {
		t.Fatalf("create s1: %v", err)
	}
	if _, err := sessions.Create("tenant-b", "2025-03-26", nil); err != nil {
		t.Fatalf("create s2: %v", err)
	}
	if callerEvicted.Load() != 1 {
		t.Fatalf("expected pre-existing caller OnEvict to run on eviction, got %d", callerEvicted.Load())
	}

	jobs := NewJobStore()
	jobs.SetRetention(time.Minute, 5)
	if jobs.maxPerTenant > 5 {
		t.Fatalf("expected maxPerTenant clamped <= maxJobs (5), got %d", jobs.maxPerTenant)
	}

	if !resultHasIsError(ToolResult{IsError: true}) {
		t.Fatal("expected resultHasIsError(ToolResult{IsError:true}) == true")
	}
	if !resultHasIsError(&ToolResult{IsError: true}) {
		t.Fatal("expected resultHasIsError(&ToolResult{IsError:true}) == true")
	}
}
