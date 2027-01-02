package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dervgen/solum/mcp/skillpack"
)

// ErrCodeDevTunnelDisallowed is returned with HTTP 403 when caller-configured
// forbidden development headers hit a production (RequireAuth=true) MCP gateway.
const ErrCodeDevTunnelDisallowed = -32005

// RPCRequest is a JSON-RPC 2.0 request envelope.
type RPCRequest struct {
	ID      any             `json:"id,omitempty"`
	JSONRPC string          `json:"jsonrpc"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

// RPCError is a JSON-RPC 2.0 error object.
type RPCError struct {
	Data    any    `json:"data,omitempty"`
	Message string `json:"message"`
	Code    int    `json:"code"`
}

// RPCResponse is a JSON-RPC 2.0 response envelope.
type RPCResponse struct {
	ID      any       `json:"id,omitempty"`
	Result  any       `json:"result,omitempty"`
	Error   *RPCError `json:"error,omitempty"`
	JSONRPC string    `json:"jsonrpc"`
}

// Tool describes one MCP tool definition exposed via tools/list.
type Tool struct {
	InputSchema map[string]any `json:"inputSchema,omitempty"`
	Annotations map[string]any `json:"annotations,omitempty"`
	Name        string         `json:"name"`
	Description string         `json:"description,omitempty"`
}

// ContentBlock is a single item inside an MCP tools/call result content array.
type ContentBlock struct {
	Type     string `json:"type"`
	Text     string `json:"text,omitempty"`
	Data     string `json:"data,omitempty"`
	MIMEType string `json:"mimeType,omitempty"`
}

// ToolResult is the canonical MCP tools/call result payload.
type ToolResult struct {
	StructuredContent any            `json:"structuredContent,omitempty"`
	Content           []ContentBlock `json:"content"`
	IsError           bool           `json:"isError,omitempty"`
}

// CallContext carries verified identity and session state into a Dispatcher invocation.
type CallContext struct {
	WorkerKey       string
	ActiveSessionID string
	Principal       Principal
	Session         Session
}

// Dispatcher handles authenticated MCP JSON-RPC methods (`tools/list`, `tools/call`,
// `resources/list`, `resources/read`, etc.) for a host gateway.
type Dispatcher interface {
	HandleRPC(ctx context.Context, call CallContext, req RPCRequest) (any, *RPCError)
}

// DispatcherFunc adapts an ordinary function to Dispatcher.
type DispatcherFunc func(ctx context.Context, call CallContext, req RPCRequest) (any, *RPCError)

// HandleRPC invokes f.
func (f DispatcherFunc) HandleRPC(ctx context.Context, call CallContext, req RPCRequest) (any, *RPCError) {
	return f(ctx, call, req)
}

// ProtectedResourceMetadata conforms to RFC 9728 OAuth 2.0 Protected Resource Metadata.
type ProtectedResourceMetadata struct {
	Resource               string   `json:"resource"`
	AuthorizationServers   []string `json:"authorization_servers"`
	ScopesSupported        []string `json:"scopes_supported"`
	BearerMethodsSupported []string `json:"bearer_methods_supported"`
}

// SessionTarget carries the resolved recursive Session node and worker key for a dispatched RPC.
type SessionTarget struct {
	SessionID string
	WorkerKey string
	ScopePath string
}

// SessionTreeHooks optionally binds Handler to a recursive Session tree.
type SessionTreeHooks interface {
	OnInitialize(ctx context.Context, tenantSub, connSessionID string) error
	ResolveTarget(ctx context.Context, tenantSub, connSessionID, headerActiveID, metaSessionID string) (SessionTarget, error)
	RecordToolCall(ctx context.Context, tenantSub string, target SessionTarget, toolName string, args json.RawMessage, durationMS int64, isError bool) error
}

// Config configures a Streamable HTTP MCP Handler.
type Config struct {
	Validator           TokenValidator
	Dispatcher          Dispatcher
	ReadOnlyDispatcher  Dispatcher
	Sessions            *SessionStore
	Jobs                *JobStore
	SessionTree         SessionTreeHooks
	Clock               func() time.Time
	OnSessionClose      func(tenantSub, sessionID string)
	ServerName          string
	ServerVersion       string
	ResourceURI         string
	ResourceMetadataURL string
	BrowserRedirectURL  string
	Instructions        string
	// ActiveSessionHeader overrides HeaderActiveSessionID (defaults to HeaderActiveSessionID).
	ActiveSessionHeader string
	// ExperimentalCapabilities optionally injects entries under initialize capabilities.experimental.
	ExperimentalCapabilities map[string]any
	AuthorizationServers     []string
	ScopesSupported          []string
	AllowedOrigins           []string
	// AllowedOriginSuffixes permits HTTPS origins matching these exact hosts or ".suffix" patterns.
	AllowedOriginSuffixes []string
	// ForbiddenProdHeaders rejects requests carrying any of these non-empty/truthy headers when RequireAuth is true.
	ForbiddenProdHeaders []string
	MaxBodyBytes         int64
	RequireAuth          bool
	// EnableSSEStream enables Streamable HTTP GET /mcp SSE notifications (e.g. notifications/tools/list_changed).
	// When false, GET /mcp returns 405 Method Not Allowed.
	EnableSSEStream bool
}

const (
	defaultMaxSSESubsPerTenant = 64
	defaultSSEKeepalive        = 15 * time.Second
)

type sseSubscriber struct {
	ch        chan string
	done      chan struct{}
	tenantSub string
	sessionID string
	closeOnce sync.Once
}

func (s *sseSubscriber) close() {
	s.closeOnce.Do(func() {
		close(s.done)
	})
}

// Handler serves MCP Streamable HTTP (`POST/GET/DELETE /mcp`) and RFC 9728 metadata.
type Handler struct {
	validator             TokenValidator
	dispatcher            Dispatcher
	readOnlyDispatcher    Dispatcher
	sessionTree           SessionTreeHooks
	sessions              *SessionStore
	jobs                  *JobStore
	clock                 func() time.Time
	onSessionClose        func(tenantSub, sessionID string)
	experimentalCaps      map[string]any
	sseSubs               map[uint64]*sseSubscriber
	serverName            string
	serverVersion         string
	resourceURI           string
	metadataURL           string
	browserRedirectURL    string
	instructions          string
	activeSessionHeader   string
	authServers           []string
	scopes                []string
	allowedOrigins        []string
	allowedOriginSuffixes []string
	forbiddenProdHeaders  []string
	maxBodyBytes          int64
	sseSeq                atomic.Uint64
	sseMu                 sync.RWMutex
	requireAuth           bool
	enableSSEStream       bool
}

// NewHandler constructs a production Streamable HTTP MCP handler.
func NewHandler(cfg Config) *Handler {
	clock := cfg.Clock
	if clock == nil {
		clock = time.Now
	}
	sessions := cfg.Sessions
	if sessions == nil {
		sessions = NewSessionStoreWithOptions(DefaultSessionTTL, DefaultMaxSessions, clock)
	}
	jobs := cfg.Jobs
	if jobs == nil {
		jobs = NewJobStoreWithOptions(DefaultJobTTL, DefaultMaxJobs, clock)
	}
	maxBody := cfg.MaxBodyBytes
	if maxBody <= 0 {
		maxBody = DefaultMaxBodyBytes
	}
	scopes := slices.Clone(cfg.ScopesSupported)
	if len(scopes) == 0 {
		scopes = []string{
			"openid",
			"mcp:tools:read",
			"mcp:tools:write",
		}
	}
	authServers := slices.Clone(cfg.AuthorizationServers)
	serverName := strings.TrimSpace(cfg.ServerName)
	if serverName == "" {
		serverName = "solum-mcp"
	}
	serverVersion := strings.TrimSpace(cfg.ServerVersion)
	if serverVersion == "" {
		serverVersion = defaultServerVersion
	}
	resourceURI := strings.TrimSpace(cfg.ResourceURI)
	metadataURL := strings.TrimSpace(cfg.ResourceMetadataURL)
	if metadataURL == "" && resourceURI != "" {
		metadataURL = deriveProtectedResourceMetadataURL(resourceURI)
	}
	activeHdr := strings.TrimSpace(cfg.ActiveSessionHeader)
	if activeHdr == "" {
		activeHdr = HeaderActiveSessionID
	}
	instructions := strings.TrimSpace(cfg.Instructions)
	if instructions == "" {
		instructions = skillpack.BuildServerInstructions(serverName, resourceURI)
	}

	var expCaps map[string]any
	if len(cfg.ExperimentalCapabilities) > 0 {
		expCaps = make(map[string]any, len(cfg.ExperimentalCapabilities))
		for k, v := range cfg.ExperimentalCapabilities {
			expCaps[k] = v
		}
	}

	h := &Handler{
		validator:             cfg.Validator,
		dispatcher:            cfg.Dispatcher,
		readOnlyDispatcher:    cfg.ReadOnlyDispatcher,
		sessions:              sessions,
		jobs:                  jobs,
		sessionTree:           cfg.SessionTree,
		clock:                 clock,
		onSessionClose:        cfg.OnSessionClose,
		serverName:            serverName,
		serverVersion:         serverVersion,
		resourceURI:           resourceURI,
		metadataURL:           metadataURL,
		browserRedirectURL:    strings.TrimSpace(cfg.BrowserRedirectURL),
		instructions:          instructions,
		activeSessionHeader:   activeHdr,
		experimentalCaps:      expCaps,
		authServers:           authServers,
		scopes:                scopes,
		allowedOrigins:        slices.Clone(cfg.AllowedOrigins),
		allowedOriginSuffixes: slices.Clone(cfg.AllowedOriginSuffixes),
		forbiddenProdHeaders:  slices.Clone(cfg.ForbiddenProdHeaders),
		maxBodyBytes:          maxBody,
		requireAuth:           cfg.RequireAuth,
		enableSSEStream:       cfg.EnableSSEStream,
		sseSubs:               make(map[uint64]*sseSubscriber),
	}
	userOnClose := cfg.OnSessionClose
	sessions.AddOnEvict(func(tenantSub, sessionID string) {
		h.closeSessionSSE(tenantSub, sessionID)
		if userOnClose != nil {
			userOnClose(tenantSub, sessionID)
		}
	})
	return h
}

func (h *Handler) closeSessionSSE(tenantSub, sessionID string) {
	if h == nil || sessionID == "" {
		return
	}
	h.sseMu.RLock()
	for _, sub := range h.sseSubs {
		if sub.sessionID == sessionID && (tenantSub == "" || sub.tenantSub == tenantSub) {
			sub.close()
		}
	}
	h.sseMu.RUnlock()
}

// Jobs returns the handler's tenant-scoped async JobStore.
func (h *Handler) Jobs() *JobStore {
	return h.jobs
}

// Sessions returns the handler's tenant-scoped SessionStore.
func (h *Handler) Sessions() *SessionStore {
	return h.sessions
}

// ResourceURI returns the canonical RFC 8707 protected resource URI served by this handler.
func (h *Handler) ResourceURI() string {
	return h.resourceURI
}

// ResourceMetadataURL returns the RFC 9728 protected resource metadata endpoint URL.
func (h *Handler) ResourceMetadataURL() string {
	return h.metadataURL
}

// AuthServers returns a copy of the configured OAuth 2.1 authorization server issuer URLs.
func (h *Handler) AuthServers() []string {
	return slices.Clone(h.authServers)
}

// ProtectedResourceMetadata returns the RFC 9728 metadata payload.
func (h *Handler) ProtectedResourceMetadata() ProtectedResourceMetadata {
	return ProtectedResourceMetadata{
		Resource:               h.resourceURI,
		AuthorizationServers:   slices.Clone(h.authServers),
		ScopesSupported:        slices.Clone(h.scopes),
		BearerMethodsSupported: []string{"header"},
	}
}

// ServeProtectedResourceMetadata serves GET /.well-known/oauth-protected-resource (RFC 9728).
func (h *Handler) ServeProtectedResourceMetadata(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, http.StatusOK, h.ProtectedResourceMetadata())
}

// NotifyToolsListChanged broadcasts a JSON-RPC notifications/tools/list_changed
// event to connected SSE streams. When tenantSub is empty, all subscribers receive it.
func (h *Handler) NotifyToolsListChanged(tenantSub string) int {
	if h == nil {
		return 0
	}
	const payload = `{"jsonrpc":"2.0","method":"notifications/tools/list_changed"}`
	h.sseMu.RLock()
	defer h.sseMu.RUnlock()
	delivered := 0
	for _, sub := range h.sseSubs {
		if tenantSub != "" && sub.tenantSub != tenantSub {
			continue
		}
		select {
		case sub.ch <- payload:
			delivered++
		default:
		}
	}
	return delivered
}

// ServeHTTP implements http.Handler by delegating to ServeMCP.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.ServeMCP(w, r)
}

// ServeMCP serves POST / GET / DELETE /mcp following MCP Streamable HTTP.
func (h *Handler) ServeMCP(w http.ResponseWriter, r *http.Request) {
	if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
		if !h.isAllowedOrigin(origin) {
			writeJSON(w, http.StatusForbidden, map[string]string{
				fieldError:   "forbidden_origin",
				fieldMessage: "Origin header is not permitted by remote MCP policy.",
			})
			return
		}
		w.Header().Set("Access-Control-Allow-Origin", origin)
		w.Header().Set("Vary", "Origin")
		w.Header().Set("Access-Control-Expose-Headers", HeaderSessionID+", "+h.activeSessionHeader+", "+HeaderProtocolVersion)
	}

	if r.Method == http.MethodOptions {
		w.Header().Set("Access-Control-Allow-Methods", "POST, GET, DELETE, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, Accept, Last-Event-ID, "+HeaderSessionID+", "+h.activeSessionHeader+", "+HeaderProtocolVersion)
		w.WriteHeader(http.StatusNoContent)
		return
	}

	if h.requireAuth {
		if hdr, bad := h.hasForbiddenProdHeader(r); bad {
			writeJSON(w, http.StatusForbidden, RPCResponse{
				JSONRPC: jsonRPCVersion,
				Error: &RPCError{
					Code:    ErrCodeDevTunnelDisallowed,
					Message: fmt.Sprintf("dev_tunnel_disallowed_in_prod: header %s is forbidden on production MCP gateways", hdr),
				},
			})
			return
		}
	}

	if r.Method == http.MethodGet && h.browserRedirectURL != "" &&
		strings.TrimSpace(r.Header.Get("Authorization")) == "" &&
		strings.Contains(strings.ToLower(r.Header.Get("Accept")), "text/html") {
		http.Redirect(w, r, h.browserRedirectURL, http.StatusFound) //nolint:gosec // G710: operator-configured static console URL
		return
	}

	principal, ok := h.authenticate(w, r)
	if !ok {
		return
	}

	switch r.Method {
	case http.MethodPost:
		h.handlePost(w, r, principal)
	case http.MethodDelete:
		h.handleDelete(w, r, principal)
	case http.MethodGet:
		if !h.enableSSEStream {
			w.Header().Set("Allow", "POST, DELETE, OPTIONS")
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{
				fieldError:   "method_not_allowed",
				fieldMessage: "Standalone SSE GET is disabled on this endpoint; use Streamable HTTP POST.",
			})
			return
		}
		h.handleGetSSE(w, r, principal)
	default:
		w.Header().Set("Allow", "POST, GET, DELETE, OPTIONS")
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (h *Handler) handleGetSSE(w http.ResponseWriter, r *http.Request, principal Principal) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeJSON(w, http.StatusInternalServerError, map[string]string{fieldError: "streaming_unsupported"})
		return
	}
	sessionID := strings.TrimSpace(r.Header.Get(HeaderSessionID))
	if sessionID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{
			fieldError:   "missing_session_id",
			fieldMessage: "Mcp-Session-Id header is required for GET SSE stream",
		})
		return
	}
	if _, err := h.sessions.Resolve(sessionID, principal.Subject); err != nil {
		status := http.StatusNotFound
		if errors.Is(err, ErrSessionCrossTenant) {
			status = http.StatusForbidden
		}
		writeJSON(w, status, map[string]string{fieldError: err.Error()})
		return
	}
	w.Header().Set(HeaderSessionID, sessionID)

	subID := h.sseSeq.Add(1)
	sub := &sseSubscriber{
		tenantSub: principal.Subject,
		sessionID: sessionID,
		ch:        make(chan string, 16),
		done:      make(chan struct{}),
	}
	h.sseMu.Lock()
	tenantSubs := 0
	for _, existing := range h.sseSubs {
		if existing.tenantSub == principal.Subject {
			tenantSubs++
		}
	}
	if tenantSubs >= defaultMaxSSESubsPerTenant {
		h.sseMu.Unlock()
		writeJSON(w, http.StatusTooManyRequests, map[string]string{
			fieldError:   "too_many_sse_streams",
			fieldMessage: "tenant SSE stream limit reached",
		})
		return
	}
	h.sseSubs[subID] = sub
	h.sseMu.Unlock()
	defer func() {
		h.sseMu.Lock()
		delete(h.sseSubs, subID)
		h.sseMu.Unlock()
	}()

	// Re-verify session existence after registering sub to close the TOCTOU window
	// where DELETE /mcp or TTL eviction ran closeSessionSSE prior to insertion.
	if _, err := h.sessions.Resolve(sessionID, principal.Subject); err != nil {
		sub.close()
		status := http.StatusNotFound
		if errors.Is(err, ErrSessionCrossTenant) {
			status = http.StatusForbidden
		}
		writeJSON(w, status, map[string]string{fieldError: err.Error()})
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.WriteHeader(http.StatusOK)
	if _, wErr := fmt.Fprint(w, ": connected\n\n"); wErr != nil {
		return
	}
	flusher.Flush()

	keepalive := time.NewTicker(defaultSSEKeepalive)
	defer keepalive.Stop()

	var evID uint64
	for {
		select {
		case <-r.Context().Done():
			return
		case <-sub.done:
			return
		case <-keepalive.C:
			if _, wErr := fmt.Fprint(w, ": keepalive\n\n"); wErr != nil {
				return
			}
			flusher.Flush()
		case msg := <-sub.ch:
			evID++
			if _, wErr := fmt.Fprintf(w, "id: %d\nevent: message\ndata: %s\n\n", evID, msg); wErr != nil {
				return
			}
			flusher.Flush()
		}
	}
}

func (h *Handler) hasForbiddenProdHeader(r *http.Request) (string, bool) {
	for _, hdr := range h.forbiddenProdHeaders {
		val := strings.ToLower(strings.TrimSpace(r.Header.Get(hdr)))
		if val != "" && val != "false" && val != "0" {
			return hdr, true
		}
	}
	return "", false
}
