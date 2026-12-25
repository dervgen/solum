package solumgin

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/fstest"
	"time"

	"github.com/dervgen/solum/core/health"
	"github.com/dervgen/solum/core/httpmw"
	"github.com/dervgen/solum/core/spa"
	"github.com/dervgen/solum/server/authmw"
	"github.com/dervgen/solum/server/feature"
	"github.com/dervgen/solum/server/ratelimit"
	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
)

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

	flags := feature.NewMemoryStore()
	flags.Set("alpha", feature.Flag{Enabled: true, Percentage: 100})
	eval := feature.NewEvaluator(flags)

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
	MountSPA(r, spaH)

	api := r.Group("/api")
	api.Use(AuthMiddleware(auth), RequireScope("read"), RateLimitTokenBucket(ratelimit.NewTokenBucket(10, 5)))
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
