package mcp

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
)

var supportedProtocolVersionList = []string{
	ProtocolVersionCompat,
	ProtocolVersion20250326,
	ProtocolVersion20250618,
	ProtocolVersion20251125,
	ProtocolVersion20260126,
}

func (h *Handler) handlePost(w http.ResponseWriter, r *http.Request, principal Principal) {
	if protoHdr := strings.TrimSpace(r.Header.Get(HeaderProtocolVersion)); protoHdr != "" && !isSupportedProtocolVersion(protoHdr) {
		writeJSON(w, http.StatusBadRequest, RPCResponse{
			JSONRPC: jsonRPCVersion,
			Error: &RPCError{
				Code: -32600,
				Message: fmt.Sprintf(
					"unsupported %s header %q (supported: %s)",
					HeaderProtocolVersion,
					protoHdr,
					strings.Join(supportedProtocolVersionList, ", "),
				),
			},
		})
		return
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, h.maxBodyBytes+1))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, RPCResponse{
			JSONRPC: jsonRPCVersion,
			Error:   &RPCError{Code: -32700, Message: "failed to read request body"},
		})
		return
	}
	if int64(len(body)) > h.maxBodyBytes {
		writeJSON(w, http.StatusRequestEntityTooLarge, RPCResponse{
			JSONRPC: jsonRPCVersion,
			Error:   &RPCError{Code: -32600, Message: "request body exceeds maximum allowed size"},
		})
		return
	}

	var req RPCRequest
	if err := json.Unmarshal(body, &req); err != nil || req.JSONRPC != jsonRPCVersion || strings.TrimSpace(req.Method) == "" {
		writeJSON(w, http.StatusBadRequest, RPCResponse{
			JSONRPC: jsonRPCVersion,
			Error:   &RPCError{Code: -32600, Message: "invalid JSON-RPC 2.0 request"},
		})
		return
	}

	if req.Method == "initialize" {
		h.handleInitialize(w, r, principal, req)
		return
	}

	sessionID := strings.TrimSpace(r.Header.Get(HeaderSessionID))
	isNotification := req.Method == "notifications/initialized" || strings.HasPrefix(req.Method, "notifications/")
	isPing := req.Method == "ping"
	isReadOnlyDiscovery := req.Method == methodToolsList ||
		req.Method == "resources/list" ||
		req.Method == "resources/read" ||
		req.Method == "prompts/list" ||
		req.Method == "prompts/get"

	var sess *Session
	if sessionID != "" {
		sess, err = h.sessions.Resolve(sessionID, principal.Subject)
		if errors.Is(err, ErrSessionCrossTenant) {
			writeJSON(w, http.StatusForbidden, RPCResponse{
				JSONRPC: jsonRPCVersion,
				ID:      req.ID,
				Error:   &RPCError{Code: -32003, Message: "cross-tenant session access denied"},
			})
			return
		}
		if err != nil {
			writeJSON(w, http.StatusNotFound, RPCResponse{
				JSONRPC: jsonRPCVersion,
				ID:      req.ID,
				Error:   &RPCError{Code: -32001, Message: "unknown or expired MCP session"},
			})
			return
		}
	} else {
		canRunReadOnly := isReadOnlyDiscovery && h.readOnlyDispatcher != nil
		if !isNotification && !isPing && !canRunReadOnly {
			writeJSON(w, http.StatusBadRequest, RPCResponse{
				JSONRPC: jsonRPCVersion,
				ID:      req.ID,
				Error:   &RPCError{Code: -32001, Message: "missing required Mcp-Session-Id header; call initialize first"},
			})
			return
		}
		sess = &Session{
			TenantSub:       principal.Subject,
			WorkspaceID:     "ws_stateless_" + sanitizeSub(principal.Subject),
			ProtocolVersion: negotiateProtocolVersion(r.Header.Get(HeaderProtocolVersion)),
			PinnedProfiles:  parsePinnedProfiles(r.URL.Query().Get("profiles")),
		}
	}

	w.Header().Set(HeaderProtocolVersion, sess.ProtocolVersion)
	if sess.ID != "" {
		w.Header().Set(HeaderSessionID, sess.ID)
	}

	if isNotification {
		w.WriteHeader(http.StatusAccepted)
		return
	}

	if isPing {
		writeJSON(w, http.StatusOK, RPCResponse{
			JSONRPC: jsonRPCVersion,
			ID:      req.ID,
			Result:  map[string]any{},
		})
		return
	}

	targetDispatcher := h.dispatcher
	if isReadOnlyDiscovery && h.readOnlyDispatcher != nil {
		targetDispatcher = h.readOnlyDispatcher
	}
	if targetDispatcher == nil {
		writeJSON(w, http.StatusOK, RPCResponse{
			JSONRPC: jsonRPCVersion,
			ID:      req.ID,
			Error:   &RPCError{Code: -32601, Message: "mcp dispatcher not configured"},
		})
		return
	}

	callCtx := CallContext{
		Principal: principal,
		Session:   *sess,
	}
	var resolvedTarget SessionTarget
	hasTarget := false
	if h.sessionTree != nil && sess.ID != "" {
		headerActive := strings.TrimSpace(r.Header.Get(h.activeSessionHeader))
		metaSID := extractMetaSessionID(req.Params)
		t, tErr := h.sessionTree.ResolveTarget(r.Context(), principal.Subject, sess.ID, headerActive, metaSID)
		if tErr != nil {
			writeJSON(w, http.StatusOK, RPCResponse{
				JSONRPC: jsonRPCVersion,
				ID:      req.ID,
				Error:   &RPCError{Code: -32009, Message: tErr.Error()},
			})
			return
		}
		resolvedTarget = t
		hasTarget = true
		callCtx.ActiveSessionID = t.SessionID
		callCtx.WorkerKey = t.WorkerKey
	}

	startTime := h.clock()
	res, rpcErr := targetDispatcher.HandleRPC(r.Context(), callCtx, req)
	durationMS := h.clock().Sub(startTime).Milliseconds()
	if hasTarget && req.Method == "tools/call" {
		toolName, toolArgs := extractToolCallNameAndArgs(req.Params)
		isErr := rpcErr != nil || resultHasIsError(res)
		if recErr := h.sessionTree.RecordToolCall(r.Context(), principal.Subject, resolvedTarget, toolName, toolArgs, durationMS, isErr); recErr != nil {
			slog.Warn("mcp session tree RecordToolCall failed", "session_id", resolvedTarget.SessionID, "tool", toolName, "error", recErr)
			if rpcErr == nil {
				rpcErr = &RPCError{Code: -32009, Message: recErr.Error()}
				res = nil
			}
		}
	}
	if rpcErr != nil {
		writeJSON(w, http.StatusOK, RPCResponse{
			JSONRPC: jsonRPCVersion,
			ID:      req.ID,
			Error:   rpcErr,
		})
		return
	}

	writeJSON(w, http.StatusOK, RPCResponse{
		JSONRPC: jsonRPCVersion,
		ID:      req.ID,
		Result:  res,
	})
}

func (h *Handler) handleInitialize(w http.ResponseWriter, r *http.Request, principal Principal, req RPCRequest) {
	if h.requireAuth && !principal.HasAnyMCPScope() {
		writeJSON(w, http.StatusForbidden, map[string]string{
			fieldError:   "insufficient_scope",
			fieldMessage: "initialize requires at least one mcp:* scope",
		})
		return
	}
	var params struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	if len(req.Params) > 0 {
		if err := json.Unmarshal(req.Params, &params); err != nil {
			writeJSON(w, http.StatusOK, RPCResponse{
				JSONRPC: jsonRPCVersion,
				ID:      req.ID,
				Error:   &RPCError{Code: -32602, Message: "invalid initialize params"},
			})
			return
		}
	}
	proto := negotiateProtocolVersion(params.ProtocolVersion)
	pinned := parsePinnedProfiles(r.URL.Query().Get("profiles"))

	sess, err := h.sessions.Create(principal.Subject, proto, pinned)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, RPCResponse{
			JSONRPC: jsonRPCVersion,
			ID:      req.ID,
			Error:   &RPCError{Code: -32603, Message: "failed to allocate remote session"},
		})
		return
	}

	w.Header().Set(HeaderSessionID, sess.ID)
	w.Header().Set(HeaderProtocolVersion, proto)
	const fieldListChanged = "listChanged"
	caps := map[string]any{
		"tools":     map[string]any{fieldListChanged: h.enableSSEStream},
		"resources": map[string]any{"subscribe": false, fieldListChanged: false},
		"prompts":   map[string]any{fieldListChanged: false},
	}
	if h.sessionTree != nil {
		if initErr := h.sessionTree.OnInitialize(r.Context(), principal.Subject, sess.ID); initErr != nil {
			slog.Warn("mcp session tree OnInitialize failed", "session_id", sess.ID, "error", initErr)
		}
	}
	if len(h.experimentalCaps) > 0 {
		caps["experimental"] = h.experimentalCaps
	}
	result := map[string]any{
		fieldProtocolVersion: proto,
		fieldCapabilities:    caps,
		"serverInfo": map[string]any{
			fieldName:    h.serverName,
			fieldVersion: h.serverVersion,
		},
		"meta": map[string]any{
			"workspace_id":    sess.WorkspaceID,
			"pinned_profiles": sess.PinnedProfiles,
		},
	}
	if h.instructions != "" {
		result["instructions"] = h.instructions
	}
	writeJSON(w, http.StatusOK, RPCResponse{
		JSONRPC: jsonRPCVersion,
		ID:      req.ID,
		Result:  result,
	})
}

// IsSupportedProtocolVersion reports whether version is in the supported MCP protocol set.
func IsSupportedProtocolVersion(version string) bool {
	return isSupportedProtocolVersion(version)
}

func isSupportedProtocolVersion(version string) bool {
	return slices.Contains(supportedProtocolVersionList, version)
}

func negotiateProtocolVersion(requested string) string {
	trimmed := strings.TrimSpace(requested)
	if trimmed != "" && isSupportedProtocolVersion(trimmed) {
		return trimmed
	}
	return ProtocolVersionLatest
}

func parsePinnedProfiles(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		trimmed := strings.TrimSpace(p)
		if trimmed != "" && !slices.Contains(out, trimmed) {
			out = append(out, trimmed)
		}
	}
	return out
}

func sanitizeSub(sub string) string {
	var b strings.Builder
	for _, r := range sub {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
			b.WriteRune(r)
		}
		if b.Len() >= 24 {
			break
		}
	}
	if b.Len() == 0 {
		return "anon"
	}
	return b.String()
}

func extractMetaSessionID(params json.RawMessage) string {
	if len(params) == 0 {
		return ""
	}
	var env struct {
		Meta struct {
			SessionID string `json:"session_id"`
		} `json:"_meta"`
	}
	if json.Unmarshal(params, &env) != nil {
		return ""
	}
	return strings.TrimSpace(env.Meta.SessionID)
}

func extractToolCallNameAndArgs(params json.RawMessage) (string, json.RawMessage) {
	if len(params) == 0 {
		return "", nil
	}
	var env struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if json.Unmarshal(params, &env) != nil {
		return "", nil
	}
	return strings.TrimSpace(env.Name), env.Arguments
}

func resultHasIsError(res any) bool {
	switch v := res.(type) {
	case ToolResult:
		return v.IsError
	case *ToolResult:
		return v != nil && v.IsError
	case map[string]any:
		b, isBool := v["isError"].(bool)
		return isBool && b
	default:
		return false
	}
}
