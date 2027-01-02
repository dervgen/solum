// Package client implements a bidirectional MCP client supporting Streamable HTTP
// (2024-11-05 .. 2026-01-26), live SSE notifications/tools/list_changed watching,
// bounded dynamic tool catalogs, RFC 9728 protected resource discovery, and stdio
// JSON-RPC subprocess transports.
package client

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dervgen/solum/core/netguard"
	"github.com/dervgen/solum/mcp"
)

const (
	// DefaultProtocolVersion advertises the latest supported Streamable HTTP version.
	DefaultProtocolVersion = mcp.ProtocolVersion20260126
	// DefaultMaxTools caps active tool catalog size per client (matches Core-12 64-tool ceiling).
	DefaultMaxTools         = 64
	defaultHTTPTimeout      = 30 * time.Second
	maxRPCResponseBytes     = 8 << 20
	maxSSEScannerBufSize    = 2 << 20
	maxCachedClientSessions = 1024
)

// ErrSessionExpired is returned when an upstream MCP server responds HTTP 404 for an
// existing Mcp-Session-Id, causing the client to evict its stale session cache entry.
var ErrSessionExpired = errors.New("mcp/client: session expired")

// HTTPOptions configures a Streamable HTTP MCP client.
type HTTPOptions struct {
	TokenProvider     func(ctx context.Context) (string, error)
	HTTPClient        *http.Client
	EndpointURL       string
	ClientName        string
	ClientVersion     string
	ProtocolVersion   string
	BearerToken       string
	MaxTools          int
	AllowLoopbackHTTP bool
}

// HTTPClient is a Streamable HTTP MCP client that also satisfies mcp.UpstreamCaller.
type HTTPClient struct {
	tokenProvider   func(ctx context.Context) (string, error)
	httpClient      *http.Client
	sessions        map[string]string
	cachedTools     map[string][]mcp.Tool
	endpointURL     string
	clientName      string
	clientVersion   string
	protocolVersion string
	bearerToken     string
	negotiated      string
	maxTools        int
	seq             atomic.Int64
	mu              sync.RWMutex
}

// NewHTTPClient validates EndpointURL (SSRF-safe unless custom HTTPClient is injected)
// and constructs a Streamable HTTP MCP client.
func NewHTTPClient(opts HTTPOptions) (*HTTPClient, error) {
	ep := strings.TrimSpace(opts.EndpointURL)
	if ep == "" {
		return nil, errors.New("mcp/client: endpoint URL is required")
	}
	u, err := url.Parse(ep)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("mcp/client: invalid endpoint URL %q", ep)
	}
	scheme := strings.ToLower(u.Scheme)
	allowHTTP := opts.AllowLoopbackHTTP && scheme == "http" && isLoopbackHost(u.Hostname())
	if scheme != "https" && !allowHTTP {
		return nil, fmt.Errorf("mcp/client: endpoint %q must use https://", ep)
	}
	hc := opts.HTTPClient
	if hc == nil {
		if opts.AllowLoopbackHTTP {
			hc = netguard.NewSafeHTTPClient(defaultHTTPTimeout, netguard.Policy{AllowLoopback: true})
		} else {
			hc = netguard.NewSafeHTTPClient(defaultHTTPTimeout)
		}
	}
	proto := strings.TrimSpace(opts.ProtocolVersion)
	if proto == "" {
		proto = DefaultProtocolVersion
	}
	name := strings.TrimSpace(opts.ClientName)
	if name == "" {
		name = "solum-mcp-client"
	}
	ver := strings.TrimSpace(opts.ClientVersion)
	if ver == "" {
		ver = "0.1.0"
	}
	maxTools := opts.MaxTools
	if maxTools <= 0 {
		maxTools = DefaultMaxTools
	}
	return &HTTPClient{
		endpointURL:     ep,
		clientName:      name,
		clientVersion:   ver,
		protocolVersion: proto,
		bearerToken:     strings.TrimSpace(opts.BearerToken),
		tokenProvider:   opts.TokenProvider,
		httpClient:      hc,
		maxTools:        maxTools,
		sessions:        make(map[string]string),
		cachedTools:     make(map[string][]mcp.Tool),
	}, nil
}

func tokenSessionKey(tok string) string {
	trimmed := strings.TrimSpace(tok)
	if trimmed == "" {
		return "_anon"
	}
	sum := sha256.Sum256([]byte(trimmed))
	return hex.EncodeToString(sum[:16])
}

func (c *HTTPClient) sessionIDFor(tok string) string {
	key := tokenSessionKey(tok)
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.sessions[key]
}

func (c *HTTPClient) setSessionIDFor(tok, sid string) {
	key := tokenSessionKey(tok)
	c.mu.Lock()
	defer c.mu.Unlock()
	if sid == "" {
		delete(c.sessions, key)
		return
	}
	if len(c.sessions) >= maxCachedClientSessions {
		clear(c.sessions)
	}
	c.sessions[key] = sid
}

// SessionID returns the active Mcp-Session-Id established for the client's default credential.
func (c *HTTPClient) SessionID() string {
	return c.sessionIDFor(c.bearerToken)
}

// NegotiatedProtocolVersion returns the server-negotiated MCP protocol version.
func (c *HTTPClient) NegotiatedProtocolVersion() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.negotiated != "" {
		return c.negotiated
	}
	return c.protocolVersion
}

// Initialize performs the MCP initialize handshake + notifications/initialized notification.
func (c *HTTPClient) Initialize(ctx context.Context) error {
	return c.initializeWithToken(ctx, "")
}

func (c *HTTPClient) initializeWithToken(ctx context.Context, tokenOverride string) error {
	tok, err := c.resolveToken(ctx, tokenOverride)
	if err != nil {
		return err
	}
	params := map[string]any{
		"protocolVersion": c.protocolVersion,
		"capabilities":    map[string]any{},
		"clientInfo": map[string]any{
			"name":    c.clientName,
			"version": c.clientVersion,
		},
	}
	raw, headers, rpcErr, err := c.doRPC(ctx, tok, "initialize", params, true)
	if err != nil {
		return err
	}
	if rpcErr != nil {
		return fmt.Errorf("mcp/client initialize rpc error %d: %s", rpcErr.Code, rpcErr.Message)
	}
	var res struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	if uErr := json.Unmarshal(raw, &res); uErr != nil {
		slog.Debug("mcp/client initialize decode protocolVersion", "error", uErr)
	}

	if sid := strings.TrimSpace(headers.Get(mcp.HeaderSessionID)); sid != "" {
		c.setSessionIDFor(tok, sid)
	}
	c.mu.Lock()
	if res.ProtocolVersion != "" {
		c.negotiated = res.ProtocolVersion
	} else if pv := strings.TrimSpace(headers.Get(mcp.HeaderProtocolVersion)); pv != "" {
		c.negotiated = pv
	}
	c.mu.Unlock()

	// Send best-effort notifications/initialized per Streamable HTTP spec.
	if _, _, _, nErr := c.doRPC(ctx, tok, "notifications/initialized", map[string]any{}, false); nErr != nil {
		slog.Debug("mcp/client notifications/initialized ignored", "error", nErr)
	}
	return nil
}

// ListTools fetches tools/list from the remote MCP server (initializing automatically if needed)
// and enforces MaxTools ceiling.
func (c *HTTPClient) ListTools(ctx context.Context) ([]mcp.Tool, error) {
	return c.ListToolsWithToken(ctx, "")
}

// ListToolsWithToken implements mcp.UpstreamCaller.
func (c *HTTPClient) ListToolsWithToken(ctx context.Context, bearerToken string) ([]mcp.Tool, error) {
	tok, err := c.resolveToken(ctx, bearerToken)
	if err != nil {
		return nil, err
	}
	if c.sessionIDFor(tok) == "" {
		if err := c.initializeWithToken(ctx, tok); err != nil {
			return nil, err
		}
	}
	raw, _, rpcErr, err := c.doRPC(ctx, tok, "tools/list", map[string]any{}, true)
	if errors.Is(err, ErrSessionExpired) {
		if initErr := c.initializeWithToken(ctx, tok); initErr != nil {
			return nil, initErr
		}
		raw, _, rpcErr, err = c.doRPC(ctx, tok, "tools/list", map[string]any{}, true)
	}
	if err != nil {
		return nil, err
	}
	if rpcErr != nil {
		return nil, fmt.Errorf("mcp/client tools/list rpc error %d: %s", rpcErr.Code, rpcErr.Message)
	}
	var out struct {
		Tools []mcp.Tool `json:"tools"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("mcp/client decode tools/list: %w", err)
	}
	tools := out.Tools
	if c.maxTools > 0 && len(tools) > c.maxTools {
		tools = tools[:c.maxTools]
	}
	key := tokenSessionKey(tok)
	c.mu.Lock()
	if _, exists := c.cachedTools[key]; !exists && len(c.cachedTools) >= maxCachedClientSessions {
		clear(c.cachedTools)
	}
	c.cachedTools[key] = append([]mcp.Tool(nil), tools...)
	c.mu.Unlock()
	return tools, nil
}

// CachedTools returns the last fetched tool snapshot for the client's default credential
// without performing network I/O.
func (c *HTTPClient) CachedTools() ([]mcp.Tool, bool) {
	return c.CachedToolsForToken(c.bearerToken)
}

// CachedToolsForToken returns the last fetched tool snapshot scoped to bearerToken
// without performing network I/O.
func (c *HTTPClient) CachedToolsForToken(bearerToken string) ([]mcp.Tool, bool) {
	key := tokenSessionKey(bearerToken)
	c.mu.RLock()
	defer c.mu.RUnlock()
	tools, ok := c.cachedTools[key]
	if !ok {
		return nil, false
	}
	return append([]mcp.Tool(nil), tools...), true
}

// CallTool invokes tools/call against the remote MCP server.
func (c *HTTPClient) CallTool(ctx context.Context, toolName string, arguments any) (any, *mcp.RPCError) {
	rawArgs, err := json.Marshal(arguments)
	if err != nil {
		return nil, &mcp.RPCError{Code: -32602, Message: fmt.Sprintf("marshal tool arguments: %v", err)}
	}
	return c.CallToolWithToken(ctx, "", toolName, rawArgs)
}

// CallToolWithToken implements mcp.UpstreamCaller.
func (c *HTTPClient) CallToolWithToken(ctx context.Context, bearerToken, toolName string, arguments json.RawMessage) (any, *mcp.RPCError) {
	tok, err := c.resolveToken(ctx, bearerToken)
	if err != nil {
		return nil, &mcp.RPCError{Code: -32001, Message: err.Error()}
	}
	if c.sessionIDFor(tok) == "" {
		if err := c.initializeWithToken(ctx, tok); err != nil {
			return nil, &mcp.RPCError{Code: -32001, Message: err.Error()}
		}
	}
	var argObj any
	if len(arguments) > 0 {
		if uErr := json.Unmarshal(arguments, &argObj); uErr != nil {
			return nil, &mcp.RPCError{Code: -32602, Message: fmt.Sprintf("invalid tool arguments json: %v", uErr)}
		}
	}
	if argObj == nil {
		argObj = map[string]any{}
	}
	callParams := map[string]any{
		"name":      toolName,
		"arguments": argObj,
	}
	raw, _, rpcErr, err := c.doRPC(ctx, tok, "tools/call", callParams, true)
	if errors.Is(err, ErrSessionExpired) {
		if initErr := c.initializeWithToken(ctx, tok); initErr != nil {
			return nil, &mcp.RPCError{Code: -32001, Message: initErr.Error()}
		}
		raw, _, rpcErr, err = c.doRPC(ctx, tok, "tools/call", callParams, true)
	}
	if err != nil {
		return nil, &mcp.RPCError{Code: -32000, Message: err.Error()}
	}
	if rpcErr != nil {
		return nil, rpcErr
	}
	var decoded any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		return nil, &mcp.RPCError{Code: -32603, Message: fmt.Sprintf("decode tools/call result: %v", err)}
	}
	return decoded, nil
}

// WatchNotifications opens a Streamable HTTP GET SSE connection to listen for
// server-initiated JSON-RPC notifications (such as notifications/tools/list_changed).
// Whenever notifications/tools/list_changed arrives, it refreshes the bounded tool catalog
// and invokes onToolsChanged (if non-nil).
func (c *HTTPClient) WatchNotifications(ctx context.Context, onToolsChanged func(tools []mcp.Tool)) error {
	tok, tErr := c.resolveToken(ctx, "")
	if tErr != nil {
		return tErr
	}
	sid := c.sessionIDFor(tok)
	if sid == "" {
		if err := c.Initialize(ctx); err != nil {
			return err
		}
		if refreshed, rErr := c.resolveToken(ctx, ""); rErr == nil {
			tok = refreshed
		}
		sid = c.sessionIDFor(tok)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.endpointURL, http.NoBody)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "text/event-stream")
	if sid != "" {
		req.Header.Set(mcp.HeaderSessionID, sid)
	}
	req.Header.Set(mcp.HeaderProtocolVersion, c.NegotiatedProtocolVersion())
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}

	// Use a client without a fixed request timeout for long-lived SSE streams.
	streamClient := *c.httpClient
	streamClient.Timeout = 0
	resp, err := streamClient.Do(req) //nolint:gosec // G704: endpointURL validated in NewHTTPClient
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("mcp/client sse watch returned status %d", resp.StatusCode)
	}

	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 4096), maxSSEScannerBufSize)
	for scanner.Scan() {
		line := scanner.Text()
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		data := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if data == "" {
			continue
		}
		var notif struct {
			Method string `json:"method"`
		}
		if json.Unmarshal([]byte(data), &notif) != nil {
			continue
		}
		if notif.Method == "notifications/tools/list_changed" {
			tools, lErr := c.ListTools(ctx)
			if lErr == nil && onToolsChanged != nil {
				onToolsChanged(tools)
			}
		}
	}
	return scanner.Err()
}

// Close sends HTTP DELETE to tear down the remote MCP session if established.
func (c *HTTPClient) Close(ctx context.Context) error {
	tok, tErr := c.resolveToken(ctx, "")
	if tErr != nil {
		tok = c.bearerToken
	}
	sid := c.sessionIDFor(tok)
	if sid == "" {
		return nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, c.endpointURL, http.NoBody)
	if err != nil {
		return err
	}
	req.Header.Set(mcp.HeaderSessionID, sid)
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := c.httpClient.Do(req) //nolint:gosec // G704: endpointURL validated in NewHTTPClient
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	c.setSessionIDFor(tok, "")
	return nil
}

// DiscoverProtectedResource queries RFC 9728 /.well-known/oauth-protected-resource
// for endpointURL.
func DiscoverProtectedResource(ctx context.Context, httpClient *http.Client, endpointURL string, allowLoopbackHTTP bool) (*mcp.ProtectedResourceMetadata, error) {
	u, err := url.Parse(strings.TrimSpace(endpointURL))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("mcp/client: invalid endpoint URL %q", endpointURL)
	}
	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Hostname())
	isLoopback := host == "localhost" || host == "127.0.0.1" || host == "::1"
	if scheme != "https" {
		if scheme != "http" || !allowLoopbackHTTP || !isLoopback {
			return nil, fmt.Errorf("mcp/client: endpoint URL %q must use https (or loopback http when allowLoopbackHTTP=true)", endpointURL)
		}
	}
	metaURL := scheme + "://" + u.Host + "/.well-known/oauth-protected-resource"
	hc := httpClient
	if hc == nil {
		hc = netguard.NewSafeHTTPClient(10*time.Second, netguard.Policy{
			AllowLoopback: allowLoopbackHTTP && isLoopback,
		})
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, metaURL, http.NoBody)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := hc.Do(req) //nolint:gosec // G704: metaURL derived from validated endpointURL
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("mcp/client protected resource metadata status %d", resp.StatusCode)
	}
	const maxMetadataBytes = 1 << 20
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxMetadataBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxMetadataBytes {
		return nil, fmt.Errorf("mcp/client protected resource metadata exceeds %d bytes", maxMetadataBytes)
	}
	var meta mcp.ProtectedResourceMetadata
	if err := json.Unmarshal(body, &meta); err != nil {
		return nil, err
	}
	return &meta, nil
}

func (c *HTTPClient) resolveToken(ctx context.Context, override string) (string, error) {
	if trimmed := strings.TrimSpace(override); trimmed != "" {
		return trimmed, nil
	}
	if c.tokenProvider != nil {
		return c.tokenProvider(ctx)
	}
	return c.bearerToken, nil
}

func (c *HTTPClient) doRPC(ctx context.Context, tokenOverride, method string, params any, wantID bool) (json.RawMessage, http.Header, *mcp.RPCError, error) {
	rawParams, err := json.Marshal(params)
	if err != nil {
		return nil, nil, nil, err
	}
	envelopeReq := mcp.RPCRequest{
		JSONRPC: "2.0",
		Method:  method,
		Params:  rawParams,
	}
	if wantID {
		envelopeReq.ID = c.seq.Add(1)
	}
	payload, err := json.Marshal(envelopeReq)
	if err != nil {
		return nil, nil, nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpointURL, bytes.NewReader(payload))
	if err != nil {
		return nil, nil, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set(mcp.HeaderProtocolVersion, c.NegotiatedProtocolVersion())
	tok, err := c.resolveToken(ctx, tokenOverride)
	if err != nil {
		return nil, nil, nil, err
	}
	sentSessionID := ""
	if sid := c.sessionIDFor(tok); sid != "" && method != "initialize" {
		req.Header.Set(mcp.HeaderSessionID, sid)
		sentSessionID = sid
	}
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}

	resp, err := c.httpClient.Do(req) //nolint:gosec // G704: endpointURL validated in NewHTTPClient
	if err != nil {
		return nil, nil, nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if !wantID && resp.StatusCode == http.StatusAccepted {
		return nil, resp.Header, nil, nil
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxRPCResponseBytes+1))
	if err != nil {
		return nil, resp.Header, nil, err
	}
	if int64(len(body)) > maxRPCResponseBytes {
		return nil, resp.Header, nil, errors.New("mcp/client: response exceeds maximum size")
	}
	if resp.StatusCode == http.StatusNotFound && sentSessionID != "" {
		c.setSessionIDFor(tok, "")
		return nil, resp.Header, nil, fmt.Errorf("%w: %s", ErrSessionExpired, strings.TrimSpace(string(body)))
	}
	if resp.StatusCode >= 400 {
		return nil, resp.Header, nil, fmt.Errorf("mcp/client http status %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var rpcResp struct {
		Error  *mcp.RPCError   `json:"error"`
		Result json.RawMessage `json:"result"`
	}
	ct := strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Type")))
	if strings.HasPrefix(ct, "text/event-stream") {
		payloadBytes, sseErr := extractSSEJSONRPCFrame(body)
		if sseErr != nil {
			return nil, resp.Header, nil, sseErr
		}
		if err := json.Unmarshal(payloadBytes, &rpcResp); err != nil {
			return nil, resp.Header, nil, fmt.Errorf("mcp/client decode sse rpc response: %w", err)
		}
	} else {
		if err := json.Unmarshal(body, &rpcResp); err != nil {
			return nil, resp.Header, nil, fmt.Errorf("mcp/client decode rpc response: %w", err)
		}
	}
	return rpcResp.Result, resp.Header, rpcResp.Error, nil
}

func extractSSEJSONRPCFrame(body []byte) ([]byte, error) {
	scanner := bufio.NewScanner(bytes.NewReader(body))
	scanner.Buffer(make([]byte, 4096), maxSSEScannerBufSize)
	var (
		dataLines []string
		candidate []byte
	)
	flush := func() {
		if len(dataLines) == 0 {
			return
		}
		joined := strings.TrimSpace(strings.Join(dataLines, "\n"))
		dataLines = dataLines[:0]
		if joined == "" || joined == "[DONE]" {
			return
		}
		var probe struct {
			ID     any             `json:"id"`
			Result json.RawMessage `json:"result"`
			Error  json.RawMessage `json:"error"`
		}
		if json.Unmarshal([]byte(joined), &probe) == nil && (len(probe.Result) > 0 || len(probe.Error) > 0 || probe.ID != nil) {
			candidate = []byte(joined)
		}
	}
	for scanner.Scan() {
		line := strings.TrimRight(scanner.Text(), "\r")
		if line == "" {
			flush()
			continue
		}
		if strings.HasPrefix(line, ":") {
			continue
		}
		if strings.HasPrefix(line, "data:") {
			val := strings.TrimPrefix(line, "data:")
			val = strings.TrimPrefix(val, " ")
			dataLines = append(dataLines, val)
		}
	}
	flush()
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("mcp/client scan sse rpc response: %w", err)
	}
	if len(candidate) == 0 {
		return nil, errors.New("mcp/client: sse response contained no json-rpc result frame")
	}
	return candidate, nil
}

func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.Trim(host, "[]"))
	return h == "localhost" || h == "127.0.0.1" || h == "::1"
}
