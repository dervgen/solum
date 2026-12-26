package solumgin

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	solumerrors "github.com/dervgen/solum/core/errors"
	"github.com/dervgen/solum/core/spa"
	"github.com/dervgen/solum/core/spa/spatest"
	"github.com/dervgen/solum/server/authmw"
	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
)

func TestBatch2GinAdapters(t *testing.T) {
	const secret = "0123456789abcdef0123456789abcdef"

	t.Run("internal_service_middleware_enforces_audience_app_caller_scope", func(t *testing.T) {
		r := gin.New()
		mw, shutdown := InternalServiceMiddlewareWithShutdown(InternalServiceConfig{
			Base: authmw.Config{
				JWTSecret: []byte(secret),
				Audience:  "services.asset-vault",
			},
			RequireAppPrincipal: true,
			AllowedCallers:      []string{"render-farm"},
			RequiredScope:       "services.asset_vault",
		})
		defer shutdown()
		r.GET("/internal/ping", mw, func(c *gin.Context) { c.String(http.StatusOK, "pong") })

		sign := func(claims authmw.Claims) string {
			tok := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
			raw, err := tok.SignedString([]byte(secret))
			if err != nil {
				t.Fatalf("sign: %v", err)
			}
			return raw
		}

		// User principal rejected 403
		userTok := sign(authmw.Claims{
			RegisteredClaims: jwt.RegisteredClaims{
				Subject:   "render-farm",
				Audience:  jwt.ClaimStrings{"services.asset-vault"},
				ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
			},
			Subject: "render-farm",
			UserID:  "render-farm",
			Type:    authmw.PrincipalTypeUser,
			Scopes:  []string{"services.asset_vault"},
		})
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/internal/ping", http.NoBody)
		req.Header.Set("Authorization", "Bearer "+userTok)
		r.ServeHTTP(w, req)
		if w.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for user principal, got %d body=%s", w.Code, w.Body.String())
		}

		// Valid M2M app token allowed 200
		appTok := sign(authmw.Claims{
			RegisteredClaims: jwt.RegisteredClaims{
				Subject:   "render-farm",
				Audience:  jwt.ClaimStrings{"services.asset-vault"},
				ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
			},
			Subject: "render-farm",
			Type:    authmw.PrincipalTypeApp,
			AppID:   "render-farm",
			Scopes:  []string{"services.asset_vault"},
		})
		w2 := httptest.NewRecorder()
		req2 := httptest.NewRequest(http.MethodGet, "/internal/ping", http.NoBody)
		req2.Header.Set("Authorization", "Bearer "+appTok)
		r.ServeHTTP(w2, req2)
		if w2.Code != http.StatusOK {
			t.Fatalf("expected 200 for valid app principal, got %d body=%s", w2.Code, w2.Body.String())
		}
	})

	t.Run("internal_service_middleware_fails_closed_on_empty_audience", func(t *testing.T) {
		r := gin.New()
		mw, shutdown := InternalServiceMiddlewareWithShutdown(InternalServiceConfig{
			Base: authmw.Config{JWTSecret: []byte(secret)},
		})
		defer shutdown()
		r.GET("/internal/ping", mw, func(c *gin.Context) { c.Status(http.StatusOK) })
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/internal/ping", http.NoBody))
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 when audience empty, got %d", w.Code)
		}
	})

	t.Run("gin_error_handler_and_security_headers_and_static_cors", func(t *testing.T) {
		r := gin.New()
		r.Use(SecurityHeadersWithCSP("default-src 'self'"))
		r.Use(PublicStaticCORSMiddleware(nil, spa.Options{ExtraPublicCORSPrefixes: []string{"/wasm/"}}))
		r.Use(GinErrorHandler())
		r.GET("/app-err", func(c *gin.Context) {
			_ = c.Error(solumerrors.NotFound("missing").WithFixHint("check id"))
		})
		r.GET("/raw-err", func(c *gin.Context) {
			_ = c.Error(errors.New("secret sql error"))
		})
		r.GET("/assets/app.js", func(c *gin.Context) { c.Status(http.StatusOK) })
		r.GET("/assets/../api/secret", func(c *gin.Context) { c.Status(http.StatusOK) })

		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/app-err", http.NoBody))
		if w.Code != http.StatusNotFound || !strings.Contains(w.Body.String(), "check id") {
			t.Fatalf("unexpected app-err response: %d %s", w.Code, w.Body.String())
		}
		if w.Header().Get("Content-Security-Policy") != "default-src 'self'" {
			t.Fatalf("missing custom CSP header: %q", w.Header().Get("Content-Security-Policy"))
		}

		wRaw := httptest.NewRecorder()
		r.ServeHTTP(wRaw, httptest.NewRequest(http.MethodGet, "/raw-err", http.NoBody))
		if wRaw.Code != http.StatusInternalServerError || strings.Contains(wRaw.Body.String(), "secret sql") {
			t.Fatalf("raw error leaked details: %d %s", wRaw.Code, wRaw.Body.String())
		}

		wAsset := httptest.NewRecorder()
		r.ServeHTTP(wAsset, httptest.NewRequest(http.MethodGet, "/assets/app.js", http.NoBody))
		if wAsset.Header().Get("Access-Control-Allow-Origin") != "*" {
			t.Fatalf("expected wildcard CORS on /assets/app.js")
		}
		wTrav := httptest.NewRecorder()
		r.ServeHTTP(wTrav, httptest.NewRequest(http.MethodGet, "/assets/../api/secret", http.NoBody))
		if wTrav.Header().Get("Access-Control-Allow-Origin") == "*" {
			t.Fatalf("path traversal /assets/../api/secret must NOT inherit public static CORS")
		}
	})

	t.Run("mount_spa_returns_false_without_index_and_passes_contract_with_dist", func(t *testing.T) {
		rEmpty := gin.New()
		if MountSPA(rEmpty, fstest.MapFS{"dist/.gitkeep": {Data: []byte{}}}, spa.Options{}) {
			t.Fatalf("expected MountSPA to return false when index.html is missing")
		}

		rFallback := gin.New()
		if MountSPA(rFallback, fstest.MapFS{"dist/.gitkeep": {Data: []byte{}}}, spa.Options{OnDisabledFallback: true}) {
			t.Fatalf("expected MountSPA with OnDisabledFallback to return false when index.html is missing")
		}
		wFallback := httptest.NewRecorder()
		rFallback.ServeHTTP(wFallback, httptest.NewRequest(http.MethodGet, "/api/missing", http.NoBody))
		if wFallback.Code != http.StatusNotFound || !strings.Contains(wFallback.Header().Get("Content-Type"), "application/json") {
			t.Fatalf("expected JSON 404 fallback, got %d %q", wFallback.Code, wFallback.Header().Get("Content-Type"))
		}

		rValid := gin.New()
		validFS := fstest.MapFS{
			"dist/index.html":          {Data: []byte(`<!doctype html><html><body><div id="root"></div></body></html>`)},
			"dist/assets/index-123.js": {Data: []byte(`console.log("ok");`)},
		}
		if !MountSPA(rValid, validFS, spa.Options{}) {
			t.Fatalf("expected MountSPA to return true with dist/index.html")
		}
		spatest.AssertSPARouterContract(t, spatest.RouterAssertOptions{
			Handler:           rValid,
			SampleAssetPath:   "/assets/index-123.js",
			SampleDottedRoute: "/users/alice.smith",
		})

		rNilFS := gin.New()
		if MountSPA(rNilFS, nil, spa.Options{OnDisabledFallback: true}) {
			t.Fatalf("expected MountSPA nil distFS to return false")
		}
		wNil := httptest.NewRecorder()
		rNilFS.ServeHTTP(wNil, httptest.NewRequest(http.MethodGet, "/dashboard", http.NoBody))
		if wNil.Code != http.StatusNotFound || !strings.Contains(wNil.Body.String(), `"SOLUM_NOT_FOUND"`) {
			t.Fatalf("expected MountSPA nil distFS to return unified SOLUM_NOT_FOUND JSON 404, got %d %q", wNil.Code, wNil.Body.String())
		}
	})

	t.Run("respond_validation_error_sanitizes_json_and_validator_errors", func(t *testing.T) {
		type reqPayload struct {
			UserID string `json:"user_id" binding:"required"`
		}
		r := gin.New()
		r.POST("/check", func(c *gin.Context) {
			var p reqPayload
			if err := c.ShouldBindJSON(&p); err != nil {
				RespondValidationError(c, err)
				return
			}
			c.Status(http.StatusOK)
		})

		// Malformed JSON -> malformed JSON message
		w1 := httptest.NewRecorder()
		r.ServeHTTP(w1, httptest.NewRequest(http.MethodPost, "/check", strings.NewReader("{bad")))
		if w1.Code != http.StatusBadRequest || !strings.Contains(w1.Body.String(), "malformed JSON") {
			t.Fatalf("unexpected syntax error response: %d %s", w1.Code, w1.Body.String())
		}

		// Empty body -> invalid request body
		w2 := httptest.NewRecorder()
		r.ServeHTTP(w2, httptest.NewRequest(http.MethodPost, "/check", strings.NewReader("")))
		if w2.Code != http.StatusBadRequest || !strings.Contains(w2.Body.String(), "invalid request body") {
			t.Fatalf("unexpected EOF response: %d %s", w2.Code, w2.Body.String())
		}

		// Missing required field -> request validation failed + snake_case field
		w3 := httptest.NewRecorder()
		r.ServeHTTP(w3, httptest.NewRequest(http.MethodPost, "/check", strings.NewReader("{}")))
		if w3.Code != http.StatusBadRequest || !strings.Contains(w3.Body.String(), "request validation failed") || !strings.Contains(w3.Body.String(), `"user_id"`) {
			t.Fatalf("unexpected validation response: %d %s", w3.Code, w3.Body.String())
		}
	})
}
