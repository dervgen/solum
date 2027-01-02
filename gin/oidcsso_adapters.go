package solumgin

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	solumerrors "github.com/dervgen/solum/core/errors"
	"github.com/dervgen/solum/server/authmw"
	"github.com/dervgen/solum/server/oidcsso"
	"github.com/gin-gonic/gin"
)

const (
	oidcJSONKeyUser          = "user"
	oidcJSONKeyExpiresAt     = "expires_at"
	oidcJSONKeyAuthenticated = "authenticated"
	maxOIDCCallbackBodyBytes = 16 << 10
)

// OnAuthenticatedHook runs synchronously after OIDC token verification succeeds.
type OnAuthenticatedHook func(ctx context.Context, c *gin.Context, res *oidcsso.CallbackResult) error

// OIDCRouteOptions customizes MountOIDCRoutes behavior.
type OIDCRouteOptions struct {
	OnAuthenticated OnAuthenticatedHook
	AllowGetLogout  bool
}

// OIDCBFFConfig configures MountOIDCBFF to expose /api/v1/auth/config and OIDC BFF endpoints.
type OIDCBFFConfig struct {
	OIDC         *oidcsso.Client
	RouteOptions OIDCRouteOptions
	PassportURL  string
	BasePath     string
	AuthConfig   authmw.Config
	AuthEnabled  bool
}

// AuthMiddlewareWithShutdown builds a Gin JWT auth middleware and returns a shutdown hook
// that stops any internally allocated JWKS background refresh goroutine.
func AuthMiddlewareWithShutdown(cfg authmw.Config) (gin.HandlerFunc, func()) {
	auth := authmw.NewAuthenticator(cfg)
	return AuthMiddleware(auth), auth.Close
}

// MountOIDCBFF registers /api/v1/auth/config and, when cfg.OIDC is non-nil,
// mounts standard OIDC BFF endpoints under cfg.BasePath (default "/api/v1/auth/passport").
func MountOIDCBFF(r *gin.Engine, cfg OIDCBFFConfig) {
	if r == nil {
		return
	}
	basePath := strings.TrimRight(strings.TrimSpace(cfg.BasePath), "/")
	if basePath == "" {
		basePath = "/api/v1/auth/passport"
	}
	jwksURL := strings.TrimSpace(cfg.AuthConfig.JWKSURL)
	passportEnabled := cfg.AuthEnabled &&
		(cfg.OIDC != nil || cfg.AuthConfig.JWKS != nil || jwksURL != "" || len(cfg.AuthConfig.JWTSecret) > 0)

	r.GET("/api/v1/auth/config", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{
			"passport_enabled":  passportEnabled,
			"oidc_bff_enabled":  cfg.OIDC != nil,
			"auth_enabled":      cfg.AuthEnabled,
			"issuer_url":        strings.TrimRight(strings.TrimSpace(cfg.PassportURL), "/"),
			"bff_base_path":     basePath,
			"allow_local_login": false,
		})
	})

	if cfg.OIDC != nil {
		MountOIDCRoutes(r.Group(basePath), cfg.OIDC, cfg.RouteOptions)
	}
}

// MountOIDCRoutes mounts /authorize, /callback, /refresh, /logout, and /me onto group.
func MountOIDCRoutes(group *gin.RouterGroup, client *oidcsso.Client, opts OIDCRouteOptions) {
	if group == nil || client == nil {
		return
	}
	group.GET("/authorize", func(c *gin.Context) {
		nextTarget := c.Query("next")
		if nextTarget == "" {
			nextTarget = c.Query("redirect")
		}
		authURL, err := client.StartAuth(c.Request.Context(), nextTarget)
		if err != nil {
			RespondError(c, http.StatusBadGateway, solumerrors.ECInternalError, "failed to initiate OIDC SSO", nil)
			return
		}
		if c.Query("mode") == formatJSON || c.Query("format") == formatJSON {
			c.JSON(http.StatusOK, gin.H{"authorize_url": authURL})
			return
		}
		c.Redirect(http.StatusFound, authURL)
	})

	group.GET("/callback", handleOIDCGetCallback(client, opts.OnAuthenticated))
	group.POST("/callback", handleOIDCPostCallback(client, opts.OnAuthenticated))
	group.POST("/refresh", handleOIDCPostRefresh(client))
	if opts.AllowGetLogout {
		group.GET("/logout", handleOIDCGetLogout(client))
	} else {
		group.GET("/logout", func(c *gin.Context) {
			RespondError(c, http.StatusMethodNotAllowed, solumerrors.ECBadRequest, "use POST /logout", nil)
		})
	}
	group.POST("/logout", handleOIDCPostLogout(client))
	group.GET("/me", handleOIDCMe(client))
}

// SessionToBearerMiddleware promotes a valid sealed OIDC session cookie into an
// Authorization: Bearer header for requests lacking one (blocking CSRF on unsafe methods).
func SessionToBearerMiddleware(client *oidcsso.Client) gin.HandlerFunc {
	return func(c *gin.Context) {
		if client != nil && strings.TrimSpace(c.GetHeader("Authorization")) == "" {
			if isSafeHTTPMethod(c.Request.Method) || !isCrossOriginOIDCRequest(c, client) {
				if sess, err := readOIDCSession(c, client, false); err == nil && sess != nil && sess.AccessToken != "" {
					req := c.Request.Clone(c.Request.Context())
					req.Header.Set("Authorization", "Bearer "+sess.AccessToken)
					c.Request = req
				}
			}
		}
		c.Next()
	}
}

func setOIDCSessionCookie(c *gin.Context, client *oidcsso.Client, sealed string, expiresAt time.Time) {
	maxAge := max(int(time.Until(expiresAt).Seconds()), 0)
	c.SetSameSite(http.SameSiteLaxMode)
	c.SetCookie(client.CookieName(), sealed, maxAge, "/", client.CookieDomain(), client.CookieSecure(), true)
}

func clearOIDCSessionCookie(c *gin.Context, client *oidcsso.Client) {
	c.SetSameSite(http.SameSiteLaxMode)
	c.SetCookie(client.CookieName(), "", -1, "/", client.CookieDomain(), client.CookieSecure(), true)
}

func readOIDCSession(c *gin.Context, client *oidcsso.Client, allowExpired bool) (*oidcsso.Session, error) {
	rawCookie, err := c.Cookie(client.CookieName())
	if err != nil || strings.TrimSpace(rawCookie) == "" {
		return nil, oidcsso.ErrSessionInvalid
	}
	return client.UnsealSessionCookie(c.Request.Context(), rawCookie, allowExpired)
}

func isCrossOriginOIDCRequest(c *gin.Context, client *oidcsso.Client) bool {
	if origin := strings.TrimSpace(c.GetHeader("Origin")); origin != "" {
		return !oidcsso.IsSameOriginHTTPURL(origin, client.RedirectURL())
	}
	if sfs := strings.TrimSpace(c.GetHeader("Sec-Fetch-Site")); sfs != "" {
		if !strings.EqualFold(sfs, "same-origin") && !strings.EqualFold(sfs, "none") {
			return true
		}
	}
	if referer := strings.TrimSpace(c.GetHeader("Referer")); referer != "" {
		return !oidcsso.IsSameOriginHTTPURL(referer, client.RedirectURL())
	}
	return false
}

func isSafeHTTPMethod(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodTrace:
		return true
	default:
		return false
	}
}

func publicOIDCHookErrorMessage(err error) string {
	var appErr *solumerrors.AppError
	if errors.As(err, &appErr) && strings.TrimSpace(appErr.Message) != "" {
		return appErr.Message
	}
	return "authentication rejected"
}

func handleOIDCGetCallback(client *oidcsso.Client, hook OnAuthenticatedHook) gin.HandlerFunc {
	return func(c *gin.Context) {
		if oauthErr := strings.TrimSpace(c.Query("error")); oauthErr != "" {
			status := http.StatusBadRequest
			errCode := solumerrors.ECBadRequest
			if oauthErr == "access_denied" {
				status = http.StatusForbidden
				errCode = solumerrors.ECForbidden
			}
			RespondError(c, status, errCode, "OIDC authorization declined or failed", nil)
			return
		}
		res, err := client.HandleCallback(c.Request.Context(), c.Query("code"), c.Query("state"))
		if err != nil {
			RespondError(c, http.StatusUnauthorized, solumerrors.ECUnauthorized, "OIDC callback verification failed", nil)
			return
		}
		if hook != nil {
			if hookErr := hook(c.Request.Context(), c, res); hookErr != nil {
				client.DeleteSessionCookie(c.Request.Context(), res.SealedCookie)
				RespondError(c, http.StatusForbidden, solumerrors.ECForbidden, publicOIDCHookErrorMessage(hookErr), nil)
				return
			}
		}
		setOIDCSessionCookie(c, client, res.SealedCookie, client.SessionCookieExpiresAt(res.Session))
		c.Redirect(http.StatusFound, res.RedirectAfter)
	}
}

func handleOIDCPostCallback(client *oidcsso.Client, hook OnAuthenticatedHook) gin.HandlerFunc {
	return func(c *gin.Context) {
		if isCrossOriginOIDCRequest(c, client) {
			RespondError(c, http.StatusForbidden, solumerrors.ECForbidden, "cross-origin callback rejected", nil)
			return
		}
		if c.Request != nil && c.Request.Body != nil {
			c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxOIDCCallbackBodyBytes)
		}
		var body struct {
			Code  string `json:"code"`
			State string `json:"state"`
		}
		if err := c.ShouldBindJSON(&body); err != nil {
			RespondError(c, http.StatusBadRequest, solumerrors.ECBadRequest, "invalid callback payload", nil)
			return
		}
		res, err := client.HandleCallback(c.Request.Context(), body.Code, body.State)
		if err != nil {
			RespondError(c, http.StatusUnauthorized, solumerrors.ECUnauthorized, "OIDC callback verification failed", nil)
			return
		}
		if hook != nil {
			if hookErr := hook(c.Request.Context(), c, res); hookErr != nil {
				client.DeleteSessionCookie(c.Request.Context(), res.SealedCookie)
				RespondError(c, http.StatusForbidden, solumerrors.ECForbidden, publicOIDCHookErrorMessage(hookErr), nil)
				return
			}
		}
		setOIDCSessionCookie(c, client, res.SealedCookie, client.SessionCookieExpiresAt(res.Session))
		c.JSON(http.StatusOK, gin.H{
			"access_token":       res.Session.AccessToken,
			"token_type":         "Bearer",
			oidcJSONKeyExpiresAt: res.Session.ExpiresAt,
			"redirect_after":     res.RedirectAfter,
			oidcJSONKeyUser:      res.Session.UserInfo,
		})
	}
}

func handleOIDCGetLogout(client *oidcsso.Client) gin.HandlerFunc {
	return func(c *gin.Context) {
		var idTokenHint string
		if sess, err := readOIDCSession(c, client, false); err == nil && sess != nil {
			idTokenHint = sess.IDToken
		}
		if rawCookie, err := c.Cookie(client.CookieName()); err == nil {
			client.DeleteSessionCookie(c.Request.Context(), rawCookie)
		}
		clearOIDCSessionCookie(c, client)
		logoutURL := client.EndSessionURL(c.Request.Context(), idTokenHint, c.Query("post_logout_redirect_uri"))
		c.Redirect(http.StatusFound, logoutURL)
	}
}

func handleOIDCPostLogout(client *oidcsso.Client) gin.HandlerFunc {
	return func(c *gin.Context) {
		if isCrossOriginOIDCRequest(c, client) {
			RespondError(c, http.StatusForbidden, solumerrors.ECForbidden, "cross-origin logout rejected", nil)
			return
		}
		var idTokenHint string
		if sess, err := readOIDCSession(c, client, true); err == nil && sess != nil {
			idTokenHint = sess.IDToken
		}
		if rawCookie, err := c.Cookie(client.CookieName()); err == nil {
			client.DeleteSessionCookie(c.Request.Context(), rawCookie)
		}
		clearOIDCSessionCookie(c, client)
		logoutURL := client.EndSessionURL(c.Request.Context(), idTokenHint, c.Query("post_logout_redirect_uri"))
		c.JSON(http.StatusOK, gin.H{"logout_url": logoutURL})
	}
}

func handleOIDCPostRefresh(client *oidcsso.Client) gin.HandlerFunc {
	return func(c *gin.Context) {
		if isCrossOriginOIDCRequest(c, client) {
			RespondError(c, http.StatusForbidden, solumerrors.ECForbidden, "cross-origin refresh rejected", nil)
			return
		}
		oldCookie, cookieErr := c.Cookie(client.CookieName())
		if cookieErr != nil {
			oldCookie = ""
		}
		sess, err := readOIDCSession(c, client, true)
		if err != nil {
			RespondError(c, http.StatusUnauthorized, solumerrors.ECUnauthorized, "session cookie missing or invalid", nil)
			return
		}
		next, sealed, err := client.RefreshSession(c.Request.Context(), sess)
		if err != nil {
			client.DeleteSessionCookie(c.Request.Context(), oldCookie)
			clearOIDCSessionCookie(c, client)
			RespondError(c, http.StatusUnauthorized, solumerrors.ECUnauthorized, "failed to refresh session", nil)
			return
		}
		client.DeleteSessionCookie(c.Request.Context(), oldCookie)
		setOIDCSessionCookie(c, client, sealed, client.SessionCookieExpiresAt(next))
		c.JSON(http.StatusOK, gin.H{
			oidcJSONKeyAuthenticated: true,
			oidcJSONKeyExpiresAt:     next.ExpiresAt,
			oidcJSONKeyUser:          next.UserInfo,
		})
	}
}

func handleOIDCMe(client *oidcsso.Client) gin.HandlerFunc {
	return func(c *gin.Context) {
		if sess, err := readOIDCSession(c, client, false); err == nil && sess != nil {
			c.JSON(http.StatusOK, gin.H{
				oidcJSONKeyAuthenticated: true,
				oidcJSONKeyExpiresAt:     sess.ExpiresAt,
				oidcJSONKeyUser:          sess.UserInfo,
			})
			return
		}
		if claims, ok := ClaimsFromGin(c); ok && claims != nil {
			c.JSON(http.StatusOK, gin.H{
				oidcJSONKeyAuthenticated: true,
				oidcJSONKeyUser: oidcsso.UserInfo{
					Subject:  claims.Subject,
					Username: claims.Username,
					Email:    claims.Email,
					Role:     claims.Role,
					OrgID:    claims.OrgID,
					Roles:    claims.Roles,
				},
			})
			return
		}
		RespondError(c, http.StatusUnauthorized, solumerrors.ECUnauthorized, "not authenticated", nil)
	}
}
