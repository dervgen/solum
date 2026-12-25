package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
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
