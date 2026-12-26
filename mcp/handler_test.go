package mcp

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestSessionStoreAndJobStoreAndHandler(t *testing.T) {
	now := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	sessions := NewSessionStoreWithOptions(time.Minute, 2, clock)
	var evicted []string
	sessions.SetOnEvict(func(tenantSub, sid string) {
		evicted = append(evicted, tenantSub+":"+sid)
	})
	s1, err := sessions.Create("alice", ProtocolVersion20260126, []string{"core"})
	if err != nil {
		t.Fatalf("Create s1: %v", err)
	}
	if _, err := sessions.Resolve(s1.ID, "bob"); !errors.Is(err, ErrSessionCrossTenant) {
		t.Fatalf("expected ErrSessionCrossTenant, got %v", err)
	}
	now = now.Add(2 * time.Minute)
	if n := sessions.EvictExpired(); n != 1 || len(evicted) != 1 {
		t.Fatalf("expected 1 evicted session, got n=%d evicted=%v", n, evicted)
	}

	jobs := NewJobStoreWithOptions(time.Minute, 4, clock)
	job, err := jobs.CreateRunning("alice", "ws1", "mesh_remesh", "running")
	if err != nil {
		t.Fatalf("CreateRunning: %v", err)
	}
	jobs.Complete(job.ID, map[string]any{"ok": true})
	gotJob, err := jobs.Get("alice", job.ID)
	if err != nil || gotJob.Status != JobStatusSucceeded {
		t.Fatalf("unexpected job: %+v err=%v", gotJob, err)
	}
	if _, err := jobs.Get("bob", job.ID); !errors.Is(err, ErrJobNotFound) {
		t.Fatalf("expected ErrJobNotFound for cross-tenant job access, got %v", err)
	}

	h := NewHandler(Config{
		ServerName:            "solum-test",
		ServerVersion:         "0.1.0",
		ResourceURI:           "https://mcp.example.com/mcp",
		AuthorizationServers:  []string{"https://auth.example.com"},
		ForbiddenProdHeaders:  []string{"X-Test-Dev-Bypass"},
		RequireAuth:           true,
		AllowedOriginSuffixes: []string{".example.com"},
	})
	recMeta := httptest.NewRecorder()
	h.ServeProtectedResourceMetadata(recMeta, httptest.NewRequest(http.MethodGet, "/.well-known/oauth-protected-resource", http.NoBody))
	if recMeta.Code != http.StatusOK {
		t.Fatalf("metadata expected 200, got %d", recMeta.Code)
	}

	// Forbidden prod header must return 403 even before auth
	reqBadHdr := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader([]byte(`{"jsonrpc":"2.0","id":1,"method":"ping"}`)))
	reqBadHdr.Header.Set("X-Test-Dev-Bypass", "true")
	recBadHdr := httptest.NewRecorder()
	h.ServeMCP(recBadHdr, reqBadHdr)
	if recBadHdr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on forbidden prod header, got %d", recBadHdr.Code)
	}

	// Local-dev handler without auth works cleanly
	devH := NewHandler(Config{
		ServerName: "dev-mcp",
		Dispatcher: DispatcherFunc(func(_ context.Context, _ CallContext, req RPCRequest) (any, *RPCError) {
			return map[string]any{"echo": req.Method}, nil
		}),
	})
	initBody, _ := json.Marshal(RPCRequest{JSONRPC: "2.0", ID: 1, Method: "initialize"})
	recInit := httptest.NewRecorder()
	devH.ServeMCP(recInit, httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(initBody)))
	if recInit.Code != http.StatusOK || recInit.Header().Get(HeaderSessionID) == "" {
		t.Fatalf("dev initialize failed: code=%d sid=%q", recInit.Code, recInit.Header().Get(HeaderSessionID))
	}
}

type stubUpstreamCaller struct {
	toolsByToken map[string][]Tool
	calls        []string
}

func (s *stubUpstreamCaller) ListToolsWithToken(_ context.Context, bearerToken string) ([]Tool, error) {
	return s.toolsByToken[bearerToken], nil
}

func (s *stubUpstreamCaller) CallToolWithToken(_ context.Context, bearerToken, toolName string, _ json.RawMessage) (any, *RPCError) {
	s.calls = append(s.calls, bearerToken+":"+toolName)
	return map[string]any{"caller": bearerToken, "tool": toolName}, nil
}

func TestNEG34002_SecurityMCPConformanceAndTenantRouteIsolation(t *testing.T) {
	// 1. HS256 MUST fail closed whenever RSAPublicKey or JWKS is configured.
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	hmacSecret := []byte("shared-hmac-secret-for-test-only-32bytes")
	validator := NewJWTValidator(JWTValidatorConfig{
		RSAPublicKey: &rsaKey.PublicKey,
		HMACSecret:   hmacSecret,
	})
	hsTok, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.RegisteredClaims{
		Subject:   "alice",
		ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
	}).SignedString(hmacSecret)
	if err != nil {
		t.Fatalf("sign hs256: %v", err)
	}
	if _, err := validator.ValidateToken(context.Background(), hsTok); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("expected HS256 rejected when RSA/JWKS configured, got %v", err)
	}
	rsTok, err := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.RegisteredClaims{
		Subject:   "alice",
		ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
	}).SignedString(rsaKey)
	if err != nil {
		t.Fatalf("sign rs256: %v", err)
	}
	if p, err := validator.ValidateToken(context.Background(), rsTok); err != nil || p.Subject != "alice" {
		t.Fatalf("expected valid RS256 token to pass, got p=%+v err=%v", p, err)
	}

	// 2. initialize advertises listChanged=false when EnableSSEStream=false, and GET /mcp requires Mcp-Session-Id.
	hNoSSE := NewHandler(Config{ServerName: "no-sse", EnableSSEStream: false})
	initBody, _ := json.Marshal(RPCRequest{JSONRPC: "2.0", ID: 1, Method: "initialize"})
	recNoSSE := httptest.NewRecorder()
	hNoSSE.ServeMCP(recNoSSE, httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(initBody)))
	var initResp struct {
		Result struct {
			Capabilities struct {
				Tools struct {
					ListChanged bool `json:"listChanged"`
				} `json:"tools"`
			} `json:"capabilities"`
		} `json:"result"`
	}
	if err := json.Unmarshal(recNoSSE.Body.Bytes(), &initResp); err != nil {
		t.Fatalf("decode init response: %v", err)
	}
	if initResp.Result.Capabilities.Tools.ListChanged {
		t.Fatalf("expected listChanged=false when EnableSSEStream=false")
	}

	hSSE := NewHandler(Config{ServerName: "with-sse", EnableSSEStream: true})
	recMissingSID := httptest.NewRecorder()
	hSSE.ServeMCP(recMissingSID, httptest.NewRequest(http.MethodGet, "/mcp", http.NoBody))
	if recMissingSID.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when GET /mcp omits Mcp-Session-Id, got %d body=%s", recMissingSID.Code, recMissingSID.Body.String())
	}

	// 3. CompositeDispatcher isolates toolRoutes per tenant so tenant B never overwrites tenant A.
	upA := &stubUpstreamCaller{
		toolsByToken: map[string][]Tool{
			"tok-alice": {{Name: "shared_tool"}},
			"tok-bob":   {},
		},
	}
	upB := &stubUpstreamCaller{
		toolsByToken: map[string][]Tool{
			"tok-alice": {},
			"tok-bob":   {{Name: "shared_tool"}},
		},
	}
	exchanger := func(_ context.Context, _ string, p Principal) (string, error) {
		return "tok-" + p.Subject, nil
	}
	cd := NewCompositeDispatcher(CompositeConfig{
		Upstreams: []UpstreamBackend{
			{Name: "up-a", Caller: upA, TokenExchanger: exchanger},
			{Name: "up-b", Caller: upB, TokenExchanger: exchanger},
		},
	})
	ctx := context.Background()
	aliceCtx := CallContext{Principal: Principal{Subject: "alice"}}
	bobCtx := CallContext{Principal: Principal{Subject: "bob"}}
	if _, rpcErr := cd.HandleRPC(ctx, aliceCtx, RPCRequest{Method: "tools/list"}); rpcErr != nil {
		t.Fatalf("alice tools/list: %+v", rpcErr)
	}
	if _, rpcErr := cd.HandleRPC(ctx, bobCtx, RPCRequest{Method: "tools/list"}); rpcErr != nil {
		t.Fatalf("bob tools/list: %+v", rpcErr)
	}
	callReq := RPCRequest{Method: "tools/call", Params: json.RawMessage(`{"name":"shared_tool","arguments":{}}`)}
	if _, rpcErr := cd.HandleRPC(ctx, aliceCtx, callReq); rpcErr != nil {
		t.Fatalf("alice tools/call: %+v", rpcErr)
	}
	if _, rpcErr := cd.HandleRPC(ctx, bobCtx, callReq); rpcErr != nil {
		t.Fatalf("bob tools/call: %+v", rpcErr)
	}
	if len(upA.calls) != 1 || upA.calls[0] != "tok-alice:shared_tool" {
		t.Fatalf("expected alice routed to upA, got upA.calls=%v upB.calls=%v", upA.calls, upB.calls)
	}
	if len(upB.calls) != 1 || upB.calls[0] != "tok-bob:shared_tool" {
		t.Fatalf("expected bob routed to upB, got upA.calls=%v upB.calls=%v", upA.calls, upB.calls)
	}
}

type stubTokenValidator struct{}

func (stubTokenValidator) ValidateToken(_ context.Context, _ string) (Principal, error) {
	return Principal{Subject: "usr_1", Scopes: []string{"mcp:read"}}, nil
}

func TestHandler_NegRejectsLocalhostOriginWhenAuthRequired(t *testing.T) {
	// NEG-341-02: RequireAuth=true must NOT implicitly allow http://localhost Origin.
	hAuth := NewHandler(Config{
		ServerName:  "auth-mcp",
		RequireAuth: true,
		Validator:   stubTokenValidator{},
	})
	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`))
	req.Header.Set("Origin", "http://localhost:3000")
	req.Header.Set("Authorization", "Bearer test-token")
	rec := httptest.NewRecorder()
	hAuth.ServeMCP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for unapproved localhost Origin when RequireAuth=true, got %d body=%s", rec.Code, rec.Body.String())
	}

	// Explicit AllowedOrigins still permits localhost when intentionally configured.
	hExplicit := NewHandler(Config{
		ServerName:     "auth-mcp-explicit",
		RequireAuth:    true,
		AllowedOrigins: []string{"http://localhost:3000"},
		Validator:      stubTokenValidator{},
	})
	req2 := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`))
	req2.Header.Set("Origin", "http://localhost:3000")
	req2.Header.Set("Authorization", "Bearer test-token")
	rec2 := httptest.NewRecorder()
	hExplicit.ServeMCP(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("expected 200 for explicitly allowed localhost Origin, got %d body=%s", rec2.Code, rec2.Body.String())
	}
}
