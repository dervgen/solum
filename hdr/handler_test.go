package hdr_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dervgen/solum/hdr"
)

type nestedErrEnvelope struct {
	Error struct {
		Code         string `json:"code"`
		Message      string `json:"message"`
		AgentFixHint string `json:"agent_fix_hint"`
	} `json:"error"`
}

func makeUnitFrame() *hdr.DecodedFrame {
	return &hdr.DecodedFrame{
		Width:    1,
		Height:   1,
		Channels: 4,
		RGBA:     []float32{0.5, 0.25, 0.125, 1.0},
	}
}

func TestHandler_NEG36907_500RedactionNestedEnvelopeAndUntrustedTenantHeaders(t *testing.T) {
	t.Parallel()

	// 1. Default single-tenant handler redacts 500 internal errors, returns nested envelope + nosniff,
	// and rejects spoofed X-Tenant-ID / X-Project-ID headers fail-closed.
	h := hdr.NewHandler(hdr.HandlerOptions{
		Loader: func(_ context.Context, id string) (*hdr.DecodedFrame, error) {
			if id == "boom" {
				return nil, errors.New("postgres dsn secret=topsecret-password failed")
			}
			if id == "ok" {
				return makeUnitFrame(), nil
			}
			return nil, hdr.ErrImageNotFound
		},
	})

	// 500 error must redact internal error details.
	rec500 := httptest.NewRecorder()
	h.ServeHTTP(rec500, httptest.NewRequest(http.MethodGet, "/images/boom/stats", http.NoBody))
	if rec500.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500, got %d", rec500.Code)
	}
	if got := rec500.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("expected X-Content-Type-Options=nosniff, got %q", got)
	}
	if strings.Contains(rec500.Body.String(), "topsecret-password") || strings.Contains(rec500.Body.String(), "postgres") {
		t.Fatalf("500 response leaked internal error details: %s", rec500.Body.String())
	}
	var env500 nestedErrEnvelope
	if err := json.Unmarshal(rec500.Body.Bytes(), &env500); err != nil {
		t.Fatalf("decode 500 envelope: %v body=%s", err, rec500.Body.String())
	}
	if env500.Error.Code != "HDR_INTERNAL_ERROR" || env500.Error.Message != "internal server error" {
		t.Fatalf("unexpected 500 envelope: %+v", env500)
	}

	// 404 error returns nested envelope + nosniff.
	rec404 := httptest.NewRecorder()
	h.ServeHTTP(rec404, httptest.NewRequest(http.MethodGet, "/images/missing/stats", http.NoBody))
	if rec404.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", rec404.Code)
	}
	if got := rec404.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("expected nosniff on 404, got %q", got)
	}
	var env404 nestedErrEnvelope
	if err := json.Unmarshal(rec404.Body.Bytes(), &env404); err != nil {
		t.Fatalf("decode 404 envelope: %v", err)
	}
	if env404.Error.Code != "HDR_NOT_FOUND" || env404.Error.Message == "" {
		t.Fatalf("unexpected 404 envelope: %+v", env404)
	}

	// Single-tenant request without tenant headers succeeds.
	recOK := httptest.NewRecorder()
	h.ServeHTTP(recOK, httptest.NewRequest(http.MethodGet, "/images/ok/stats", http.NoBody))
	if recOK.Code != http.StatusOK {
		t.Fatalf("expected 200 without spoofed headers, got %d body=%s", recOK.Code, recOK.Body.String())
	}

	// Spoofed unauthenticated X-Tenant-ID must be rejected with 403 when Authorizer/ScopeResolver/TrustHeaderScope are unset.
	reqSpoof := httptest.NewRequest(http.MethodGet, "/images/ok/stats", http.NoBody)
	reqSpoof.Header.Set("X-Tenant-ID", "victim-tenant")
	recSpoof := httptest.NewRecorder()
	h.ServeHTTP(recSpoof, reqSpoof)
	if recSpoof.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for spoofed X-Tenant-ID, got %d body=%s", recSpoof.Code, recSpoof.Body.String())
	}
	if got := recSpoof.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("expected nosniff on 403, got %q", got)
	}
	var env403 nestedErrEnvelope
	if err := json.Unmarshal(recSpoof.Body.Bytes(), &env403); err != nil {
		t.Fatalf("decode 403 envelope: %v", err)
	}
	if env403.Error.Code != "HDR_FORBIDDEN" || env403.Error.Message == "" {
		t.Fatalf("unexpected 403 envelope: %+v", env403)
	}

	// 2. Explicit TrustHeaderScope: true allows header-based tenant cache scoping.
	var loads int
	hTrusted := hdr.NewHandler(hdr.HandlerOptions{
		TrustHeaderScope: true,
		Loader: func(_ context.Context, _ string) (*hdr.DecodedFrame, error) {
			loads++
			return makeUnitFrame(), nil
		},
	})
	reqA := httptest.NewRequest(http.MethodGet, "/images/shared/stats", http.NoBody)
	reqA.Header.Set("X-Tenant-ID", "tenant-a")
	recA := httptest.NewRecorder()
	hTrusted.ServeHTTP(recA, reqA)
	if recA.Code != http.StatusOK {
		t.Fatalf("expected 200 with TrustHeaderScope=true, got %d", recA.Code)
	}
	reqB := httptest.NewRequest(http.MethodGet, "/images/shared/stats", http.NoBody)
	reqB.Header.Set("X-Tenant-ID", "tenant-b")
	recB := httptest.NewRecorder()
	hTrusted.ServeHTTP(recB, reqB)
	if recB.Code != http.StatusOK || loads != 2 {
		t.Fatalf("expected separate cache entries per trusted tenant (loads=2), got status=%d loads=%d", recB.Code, loads)
	}

	// 3. Explicit Authorizer overrides and isolates tenants without needing TrustHeaderScope.
	hAuth := hdr.NewHandler(hdr.HandlerOptions{
		Authorizer: func(r *http.Request, _ string) (string, error) {
			if r.Header.Get("Authorization") != "Bearer valid" {
				return "", hdr.ErrUnauthorized
			}
			return "auth-tenant", nil
		},
		Loader: func(_ context.Context, _ string) (*hdr.DecodedFrame, error) {
			return makeUnitFrame(), nil
		},
	})
	reqUnauth := httptest.NewRequest(http.MethodGet, "/images/ok/stats", http.NoBody)
	recUnauth := httptest.NewRecorder()
	hAuth.ServeHTTP(recUnauth, reqUnauth)
	if recUnauth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 from Authorizer, got %d", recUnauth.Code)
	}
	reqValid := httptest.NewRequest(http.MethodGet, "/images/ok/stats", http.NoBody)
	reqValid.Header.Set("Authorization", "Bearer valid")
	recValid := httptest.NewRecorder()
	hAuth.ServeHTTP(recValid, reqValid)
	if recValid.Code != http.StatusOK {
		t.Fatalf("expected 200 with valid Authorization, got %d", recValid.Code)
	}
}
