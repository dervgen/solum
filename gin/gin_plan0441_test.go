package solumgin

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dervgen/solum/core/httpmw"
	"github.com/dervgen/solum/server/authmw"
	"github.com/dervgen/solum/server/oidcsso"
	"github.com/gin-gonic/gin"
)

func TestHandleOIDCPostCallbackRejectsCrossOriginAndOversizedBody(t *testing.T) {
	t.Parallel()
	gin.SetMode(gin.TestMode)

	client, err := oidcsso.NewClient(oidcsso.Config{
		IssuerURL:         "https://idp.example.com",
		ClientID:          "demo-app",
		RedirectURL:       "https://app.example.com/auth/callback",
		AllowEphemeralKey: true,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	r := gin.New()
	MountOIDCRoutes(r.Group("/auth"), client, OIDCRouteOptions{})

	// Cross-origin POST /auth/callback must return 403 Forbidden.
	reqX := httptest.NewRequest(http.MethodPost, "/auth/callback", strings.NewReader(`{"code":"c","state":"s"}`))
	reqX.Header.Set("Origin", "https://evil.example")
	reqX.Header.Set("Content-Type", "application/json")
	recX := httptest.NewRecorder()
	r.ServeHTTP(recX, reqX)
	if recX.Code != http.StatusForbidden {
		t.Fatalf("cross-origin POST callback status = %d, want 403", recX.Code)
	}

	// Oversized (>16 KiB) body must be rejected with 400 Bad Request.
	big := `{"code":"` + strings.Repeat("a", 20<<10) + `","state":"s"}`
	reqBig := httptest.NewRequest(http.MethodPost, "/auth/callback", strings.NewReader(big))
	reqBig.Header.Set("Origin", "https://app.example.com")
	reqBig.Header.Set("Content-Type", "application/json")
	recBig := httptest.NewRecorder()
	r.ServeHTTP(recBig, reqBig)
	if recBig.Code != http.StatusBadRequest {
		t.Fatalf("oversized POST callback status = %d, want 400", recBig.Code)
	}
}

func TestRespondErrorOptsPropagatesRequestIDAndValidationOmitsRawValue(t *testing.T) {
	t.Parallel()
	gin.SetMode(gin.TestMode)

	type loginReq struct {
		Password string `json:"password" binding:"required,min=12"`
	}
	r := gin.New()
	r.Use(RequestID())
	r.POST("/login", func(c *gin.Context) {
		var body loginReq
		if err := c.ShouldBindJSON(&body); err != nil {
			RespondValidationError(c, err)
			return
		}
		c.Status(http.StatusOK)
	})

	req := httptest.NewRequest(http.MethodPost, "/login", bytes.NewBufferString(`{"password":"secret123"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(httpmw.RequestIDHeader, "req-plan0441-1")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
	bodyStr := rec.Body.String()
	if strings.Contains(bodyStr, "secret123") {
		t.Fatalf("validation error echoed raw secret value in response: %s", bodyStr)
	}
	var env struct {
		Error struct {
			RequestID string `json:"request_id"`
		} `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode envelope: %v", err)
	}
	if env.Error.RequestID != "req-plan0441-1" {
		t.Fatalf("request_id = %q, want req-plan0441-1", env.Error.RequestID)
	}
}

func TestTenantScopeFromClaimsEnforcesVerifiedOrgMembership(t *testing.T) {
	t.Parallel()
	gin.SetMode(gin.TestMode)

	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	req := httptest.NewRequest(http.MethodGet, "/api/items", http.NoBody)
	req.Header.Set("X-Org-ID", "org-victim")
	req.Header.Set("X-Workspace-ID", "ws-1")
	claims := &authmw.Claims{
		Subject: "user-42",
		OrgID:   "org-owner",
		Orgs:    []string{"org-owner"},
	}
	c.Request = req.WithContext(authmw.WithClaims(req.Context(), claims))

	if _, err := TenantScopeFromClaims(c); err == nil {
		t.Fatal("expected TenantScopeFromClaims to reject spoofed X-Org-ID")
	}

	c.Request.Header.Set("X-Org-ID", "org-owner")
	scope, err := TenantScopeFromClaims(c)
	if err != nil {
		t.Fatalf("TenantScopeFromClaims valid org: %v", err)
	}
	if scope.OrgID != "org-owner" || scope.WorkspaceID != "ws-1" || scope.UserID != "user-42" {
		t.Fatalf("unexpected verified scope: %+v", scope)
	}
}
