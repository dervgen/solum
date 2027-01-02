package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"
)

// TokenExchanger exchanges or mints a downstream Bearer token for an upstream
// federated Remote MCP backend on behalf of the verified caller Principal.
type TokenExchanger func(ctx context.Context, upstreamName string, principal Principal) (string, error)

// UpstreamCaller invokes JSON-RPC methods against an upstream Remote MCP server.
// Implemented by solum/mcp/client.HTTPClient or custom federated transports.
type UpstreamCaller interface {
	ListToolsWithToken(ctx context.Context, bearerToken string) ([]Tool, error)
	CallToolWithToken(ctx context.Context, bearerToken, toolName string, arguments json.RawMessage) (any, *RPCError)
}

// UpstreamBackend registers one federated Remote MCP server under CompositeDispatcher.
type UpstreamBackend struct {
	// Caller executes tools/list and tools/call against the upstream MCP server.
	Caller UpstreamCaller
	// TokenExchanger optionally obtains an audience-scoped Bearer token for this upstream.
	TokenExchanger TokenExchanger
	// Name is a stable unique identifier (e.g. "service-a", "service-b").
	Name string
	// ToolPrefix namespaces upstream tool names (e.g. "svc." -> "svc.inspect_document").
	// When empty, upstream tool names are exposed verbatim if they do not collide with local tools.
	ToolPrefix string
	// MaxTools caps how many tools this upstream may contribute (0 = unlimited).
	MaxTools int
}

const maxTenantRouteEntries = 1024

// CompositeDispatcher unifies a local Dispatcher (e.g. local agent tunnels) with
// zero or more federated upstream Remote MCP servers behind a single MCP endpoint.
type CompositeDispatcher struct {
	local        Dispatcher
	onChanged    func(tenantSub string)
	tenantRoutes map[string]map[string]upstreamRoute
	upstreams    []UpstreamBackend
	maxTools     int
	mu           sync.RWMutex
}

type upstreamRoute struct {
	upstreamName string
	backend      UpstreamBackend
}

// CompositeConfig configures a CompositeDispatcher.
type CompositeConfig struct {
	Local Dispatcher
	// OnToolsListChanged is invoked whenever upstream registration or NotifyUpstreamChanged runs.
	OnToolsListChanged func(tenantSub string)
	Upstreams          []UpstreamBackend
	// MaxTools enforces an optional global ceiling on merged tools/list results (0 = unlimited).
	MaxTools int
}

// NewCompositeDispatcher constructs a federated CompositeDispatcher.
func NewCompositeDispatcher(cfg CompositeConfig) *CompositeDispatcher {
	cd := &CompositeDispatcher{
		local:        cfg.Local,
		maxTools:     cfg.MaxTools,
		onChanged:    cfg.OnToolsListChanged,
		upstreams:    slices.Clone(cfg.Upstreams),
		tenantRoutes: make(map[string]map[string]upstreamRoute),
	}
	return cd
}

func tenantRouteKey(sub string) string {
	trimmed := strings.TrimSpace(sub)
	if trimmed == "" {
		return "_anon"
	}
	return trimmed
}

// RegisterUpstream dynamically adds or replaces an upstream federated backend and
// emits a tools/list_changed notification.
func (cd *CompositeDispatcher) RegisterUpstream(backend UpstreamBackend) {
	cd.mu.Lock()
	replaced := false
	for i, existing := range cd.upstreams {
		if existing.Name == backend.Name {
			cd.upstreams[i] = backend
			replaced = true
			break
		}
	}
	if !replaced {
		cd.upstreams = append(cd.upstreams, backend)
	}
	clear(cd.tenantRoutes)
	onChanged := cd.onChanged
	cd.mu.Unlock()
	if onChanged != nil {
		onChanged("")
	}
}

// NotifyUpstreamChanged signals downstream SSE listeners that an upstream tool
// catalog changed (e.g. after receiving notifications/tools/list_changed).
func (cd *CompositeDispatcher) NotifyUpstreamChanged(tenantSub string) {
	cd.mu.RLock()
	onChanged := cd.onChanged
	cd.mu.RUnlock()
	if onChanged != nil {
		onChanged(tenantSub)
	}
}

// HandleRPC dispatches tools/list by merging local + federated upstreams, routes
// tools/call to the owning upstream or local dispatcher, and forwards other methods locally.
func (cd *CompositeDispatcher) HandleRPC(ctx context.Context, call CallContext, req RPCRequest) (any, *RPCError) {
	switch req.Method {
	case methodToolsList:
		return cd.handleToolsList(ctx, call, req)
	case "tools/call":
		return cd.handleToolsCall(ctx, call, req)
	default:
		if cd.local == nil {
			return nil, &RPCError{Code: -32601, Message: fmt.Sprintf("method %q not supported", req.Method)}
		}
		return cd.local.HandleRPC(ctx, call, req)
	}
}

func (cd *CompositeDispatcher) handleToolsList(ctx context.Context, call CallContext, req RPCRequest) (any, *RPCError) {
	merged := make([]Tool, 0, 32)
	seen := make(map[string]bool)

	if cd.local != nil {
		localRes, rpcErr := cd.local.HandleRPC(ctx, call, req)
		if rpcErr != nil {
			return nil, rpcErr
		}
		for _, t := range extractToolSlice(localRes) {
			if t.Name == "" || seen[t.Name] {
				continue
			}
			seen[t.Name] = true
			merged = append(merged, t)
		}
	}

	cd.mu.RLock()
	upstreams := slices.Clone(cd.upstreams)
	cd.mu.RUnlock()

	newRoutes := make(map[string]upstreamRoute)
	for _, up := range upstreams {
		if up.Caller == nil {
			continue
		}
		var token string
		if up.TokenExchanger != nil {
			var tErr error
			token, tErr = up.TokenExchanger(ctx, up.Name, call.Principal)
			if tErr != nil {
				// Fail open on individual upstream token exchange so local tools remain available.
				continue
			}
		}
		upTools, err := up.Caller.ListToolsWithToken(ctx, token)
		if err != nil {
			continue
		}
		added := 0
		for _, t := range upTools {
			if up.MaxTools > 0 && added >= up.MaxTools {
				break
			}
			if cd.maxTools > 0 && len(merged) >= cd.maxTools {
				break
			}
			exposedName := up.ToolPrefix + t.Name
			if exposedName == "" || seen[exposedName] {
				continue
			}
			seen[exposedName] = true
			exposed := t
			exposed.Name = exposedName
			merged = append(merged, exposed)
			newRoutes[exposedName] = upstreamRoute{
				backend:      up,
				upstreamName: t.Name,
			}
			added++
		}
	}

	tKey := tenantRouteKey(call.Principal.Subject)
	cd.mu.Lock()
	if _, exists := cd.tenantRoutes[tKey]; !exists && len(cd.tenantRoutes) >= maxTenantRouteEntries {
		clear(cd.tenantRoutes)
	}
	cd.tenantRoutes[tKey] = newRoutes
	cd.mu.Unlock()

	if cd.maxTools > 0 && len(merged) > cd.maxTools {
		merged = merged[:cd.maxTools]
	}
	return map[string]any{"tools": merged}, nil
}

func (cd *CompositeDispatcher) handleToolsCall(ctx context.Context, call CallContext, req RPCRequest) (any, *RPCError) {
	toolName, toolArgs := extractToolCallNameAndArgs(req.Params)
	if toolName == "" {
		return nil, &RPCError{Code: -32602, Message: "missing tool name"}
	}

	route, ok := cd.resolveRoute(call.Principal.Subject, toolName)
	if !ok {
		// Prefix match fallback before tools/list warmup; when either the upstream or
		// the composite dispatcher enforces MaxTools, warm up the bounded catalog first
		// so prefix routing cannot bypass MaxTools limits.
		if prefixRoute, pOK := cd.resolveByPrefix(toolName); pOK {
			if prefixRoute.backend.MaxTools > 0 || cd.maxTools > 0 {
				_, _ = cd.handleToolsList(ctx, call, RPCRequest{Method: methodToolsList})
				route, ok = cd.resolveRoute(call.Principal.Subject, toolName)
			} else {
				route, ok = prefixRoute, true
			}
		}
	}
	if ok && route.backend.Caller != nil {
		var token string
		if route.backend.TokenExchanger != nil {
			var err error
			token, err = route.backend.TokenExchanger(ctx, route.backend.Name, call.Principal)
			if err != nil {
				return nil, &RPCError{Code: -32001, Message: fmt.Sprintf("upstream %q token exchange failed: %v", route.backend.Name, err)}
			}
		}
		return route.backend.Caller.CallToolWithToken(ctx, token, route.upstreamName, toolArgs)
	}

	if cd.local == nil {
		return nil, &RPCError{Code: -32601, Message: fmt.Sprintf("unknown tool %q", toolName)}
	}
	return cd.local.HandleRPC(ctx, call, req)
}

func (cd *CompositeDispatcher) resolveRoute(tenantSub, toolName string) (upstreamRoute, bool) {
	tKey := tenantRouteKey(tenantSub)
	cd.mu.RLock()
	defer cd.mu.RUnlock()
	routes, ok := cd.tenantRoutes[tKey]
	if !ok {
		return upstreamRoute{}, false
	}
	r, ok := routes[toolName]
	return r, ok
}

func (cd *CompositeDispatcher) resolveByPrefix(toolName string) (upstreamRoute, bool) {
	cd.mu.RLock()
	defer cd.mu.RUnlock()
	for _, up := range cd.upstreams {
		if up.ToolPrefix != "" && strings.HasPrefix(toolName, up.ToolPrefix) {
			return upstreamRoute{
				backend:      up,
				upstreamName: strings.TrimPrefix(toolName, up.ToolPrefix),
			}, true
		}
	}
	return upstreamRoute{}, false
}

func extractToolSlice(res any) []Tool {
	if res == nil {
		return nil
	}
	raw, err := json.Marshal(res)
	if err != nil {
		return nil
	}
	var env struct {
		Tools []Tool `json:"tools"`
	}
	if json.Unmarshal(raw, &env) != nil {
		return nil
	}
	return env.Tools
}
