package solumgin

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/fstest"
	"time"

	solumerrors "github.com/dervgen/solum/core/errors"
	"github.com/dervgen/solum/core/health"
	"github.com/dervgen/solum/core/httpmw"
	"github.com/dervgen/solum/core/spa"
	"github.com/dervgen/solum/core/tenant"
	"github.com/dervgen/solum/server/authmw"
	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
)

type fakeFlagEval map[string]bool

func (f fakeFlagEval) IsEnabled(_ context.Context, flagName, _ string) bool {
	return f[flagName]
}

func init() {
	gin.SetMode(gin.TestMode)
}

func TestSolumGinAdapters(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	auth := authmw.NewAuthenticator(authmw.Config{
		JWTSecret: secret,
		SkipPaths: []string{"/health", "/healthz", "/ready", "/readyz", "/metrics"},
	})
	defer auth.Close()

	eval := fakeFlagEval{"alpha": true}

	h := health.NewHandler()
	h.AddChecker("ok", health.CheckerFunc(func(_ context.Context) health.Check {
		return health.Check{Status: health.StatusUp}
	}))

	spaH, err := spa.NewHandler(fstest.MapFS{
		"dist/index.html": {Data: []byte("<html>ok</html>")},
	}, spa.Options{DistSubdir: "dist"})
	if err != nil {
		t.Fatalf("spa.NewHandler: %v", err)
	}

	r := gin.New()
	r.Use(RequestID(), SecurityHeaders(httpmw.SecurityHeadersOptions{}), Locale(), MetricsMiddleware("gin-test"), OTelMiddleware("gin-test"))
	MountHealth(r, h)
	MountMetrics(r, "/metrics")
	MountSPAHandler(r, spaH)

	api := r.Group("/api")
	api.Use(AuthMiddleware(auth), RequireScope("read"))
	api.GET("/beta", RequireFlag(eval, "alpha", nil), func(c *gin.Context) {
		cl, ok := ClaimsFromGin(c)
		if !ok || cl.OrgSlug != "acme" {
			c.Status(http.StatusInternalServerError)
			return
		}
		c.JSON(http.StatusOK, gin.H{"locale": LocaleFromGin(c), "org_slug": cl.OrgSlug})
	})

	// Health endpoint works without auth
	recH := httptest.NewRecorder()
	r.ServeHTTP(recH, httptest.NewRequest(http.MethodGet, "/readyz", http.NoBody))
	if recH.Code != http.StatusOK || recH.Header().Get(httpmw.RequestIDHeader) == "" {
		t.Fatalf("unexpected /readyz: code=%d hdr=%+v", recH.Code, recH.Header())
	}

	// Protected endpoint with valid JWT + scope + flag
	tok := jwt.NewWithClaims(jwt.SigningMethodHS256, &authmw.Claims{
		RegisteredClaims: jwt.RegisteredClaims{ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour))},
		Subject:          "usr_1",
		OrgSlug:          "acme",
		Scopes:           []string{"read"},
	})
	signed, err := tok.SignedString(secret)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/beta", http.NoBody)
	req.Header.Set("Authorization", "Bearer "+signed)
	req.Header.Set("Accept-Language", "zh-CN,en;q=0.8")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /api/beta, got %d (%s)", rec.Code, rec.Body.String())
	}

	// SPA fallback
	recSPA := httptest.NewRecorder()
	r.ServeHTTP(recSPA, httptest.NewRequest(http.MethodGet, "/dashboard", http.NoBody))
	if recSPA.Code != http.StatusOK {
		t.Fatalf("expected 200 on SPA route, got %d", recSPA.Code)
	}
}

func TestSolumGin_RequestIDEnvelopeAndTenantScope(t *testing.T) {
	r := gin.New()
	r.Use(RequestID(), TenantScope())
	r.GET("/err", func(c *gin.Context) {
		RespondErrorWithHint(c, http.StatusBadRequest, solumerrors.ECBadRequest, "bad input", nil, "provide X-Org-ID")
	})
	r.GET("/tenant", func(c *gin.Context) {
		s := TenantScopeFromGin(c)
		c.JSON(http.StatusOK, gin.H{"org": s.OrgID, "ws": s.WorkspaceID, "user": s.UserID, "legacy": s.UsedLegacyTenantHeader})
	})

	req := httptest.NewRequest(http.MethodGet, "/err", http.NoBody)
	req.Header.Set(httpmw.RequestIDHeader, "req-gin-435")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", rec.Code)
	}
	var env solumerrors.Envelope
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode envelope: %v", err)
	}
	if env.Error.RequestID != "req-gin-435" || env.Error.AgentFixHint != "provide X-Org-ID" {
		t.Fatalf("unexpected envelope: %+v", env.Error)
	}

	reqT := httptest.NewRequest(http.MethodGet, "/tenant", http.NoBody)
	reqT.Header.Set(tenant.HeaderOrgID, "org_a")
	reqT.Header.Set(tenant.HeaderLegacyTenantID, "org_old")
	reqT.Header.Set(tenant.HeaderWorkspaceID, "ws_1")
	reqT.Header.Set(tenant.HeaderUserID, "u_9")
	recT := httptest.NewRecorder()
	r.ServeHTTP(recT, reqT)
	if recT.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", recT.Code)
	}
	var body map[string]any
	if err := json.Unmarshal(recT.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode tenant body: %v", err)
	}
	if body["org"] != "org_a" || body["ws"] != "ws_1" || body["user"] != "u_9" || body["legacy"] != false {
		t.Fatalf("unexpected tenant response: %+v", body)
	}
}
