package oidcsso

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	solumerrors "github.com/dervgen/solum/core/errors"
	"github.com/dervgen/solum/core/httpx"
	"github.com/dervgen/solum/server/authmw"
)

const (
	defaultOIDCBFFBasePath   = "/api/v1/auth/passport"
	httpFormatJSON           = "json"
	maxOIDCCallbackBodyBytes = 16 << 10 // 16 KiB

	oidcHTTPJSONKeyUser          = "user"
	oidcHTTPJSONKeyExpiresAt     = "expires_at"
	oidcHTTPJSONKeyAuthenticated = "authenticated"

	oidcHTTPQueryCode               = "code"
	oidcHTTPQueryState              = "state"
	oidcHTTPQueryError              = "error"
	oidcHTTPQueryPostLogoutRedirect = "post_logout_redirect_uri"

	oidcHTTPHeaderAuthorization = "Authorization"
	oidcHTTPBearerPrefix        = "Bearer "

	errMsgOIDCCallbackFailed = "OIDC callback verification failed"
)

// HTTPOnAuthenticatedHook runs synchronously after OIDC token verification succeeds.
type HTTPOnAuthenticatedHook func(ctx context.Context, r *http.Request, res *CallbackResult) error

// HTTPRouteOptions customizes MountOIDCRoutesHTTP behavior.
type HTTPRouteOptions struct {
	OnAuthenticated HTTPOnAuthenticatedHook
	AllowGetLogout  bool
}

// HTTPBFFConfig configures MountOIDCBFFHTTP to expose /api/v1/auth/config and OIDC BFF endpoints.
type HTTPBFFConfig struct {
	OIDC         *Client
	RouteOptions HTTPRouteOptions
	PassportURL  string
	BasePath     string
	AuthConfig   authmw.Config
	AuthEnabled  bool
}

// MountOIDCBFFHTTP registers GET /api/v1/auth/config and, when cfg.OIDC is non-nil,
// delegates to MountOIDCRoutesHTTP under cfg.BasePath (default "/api/v1/auth/passport").
func MountOIDCBFFHTTP(mux *http.ServeMux, cfg HTTPBFFConfig) {
	if mux == nil {
		return
	}
	basePath := httpx.NormalizeBasePath(cfg.BasePath)
	if basePath == "" || !httpx.IsSafeBasePath(basePath) {
		basePath = defaultOIDCBFFBasePath
	}
	jwksURL := strings.TrimSpace(cfg.AuthConfig.JWKSURL)
	passportEnabled := cfg.AuthEnabled &&
		(cfg.OIDC != nil || cfg.AuthConfig.JWKS != nil || jwksURL != "" || len(cfg.AuthConfig.JWTSecret) > 0)
	issuerURL := strings.TrimRight(strings.TrimSpace(cfg.PassportURL), "/")

	mux.HandleFunc("GET /api/v1/auth/config", func(w http.ResponseWriter, _ *http.Request) {
		httpx.WriteJSON(w, http.StatusOK, map[string]any{
			"passport_enabled":  passportEnabled,
			"oidc_bff_enabled":  cfg.OIDC != nil,
			"auth_enabled":      cfg.AuthEnabled,
			"issuer_url":        issuerURL,
			"bff_base_path":     basePath,
			"allow_local_login": false,
		})
	})

	if cfg.OIDC != nil {
		MountOIDCRoutesHTTP(mux, basePath, cfg.OIDC, cfg.RouteOptions)
	}
}

// MountOIDCRoutesHTTP mounts GET <base>/authorize, GET/POST <base>/callback,
// POST <base>/refresh, GET/POST <base>/logout, and GET <base>/me onto mux with
// SameSite=Lax HttpOnly session cookies and same-origin CSRF checks on unsafe methods.
func MountOIDCRoutesHTTP(mux *http.ServeMux, basePath string, client *Client, opts HTTPRouteOptions) {
	if mux == nil || client == nil {
		return
	}
	base := httpx.NormalizeBasePath(basePath)
	if !httpx.IsSafeBasePath(base) {
		return
	}

	logoutPath := base + "/logout"
	mux.HandleFunc(http.MethodGet+" "+base+"/authorize", handleOIDCHTTPAuthorize(client))
	mux.HandleFunc(http.MethodGet+" "+base+"/callback", handleOIDCHTTPGetCallback(client, opts.OnAuthenticated))
	mux.HandleFunc(http.MethodPost+" "+base+"/callback", handleOIDCHTTPPostCallback(client, opts.OnAuthenticated))
	mux.HandleFunc(http.MethodPost+" "+base+"/refresh", handleOIDCHTTPPostRefresh(client))
	if opts.AllowGetLogout {
		mux.HandleFunc(http.MethodGet+" "+logoutPath, handleOIDCHTTPGetLogout(client))
	} else {
		mux.HandleFunc(http.MethodGet+" "+logoutPath, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Allow", http.MethodPost)
			solumerrors.WriteCodeHTTP(w, http.StatusMethodNotAllowed, solumerrors.ECBadRequest, "use POST /logout", nil, "")
		})
	}
	mux.HandleFunc(http.MethodPost+" "+logoutPath, handleOIDCHTTPPostLogout(client))
	mux.HandleFunc(http.MethodGet+" "+base+"/me", handleOIDCHTTPMe(client))
}

// SessionToBearerHTTP promotes a valid sealed OIDC session cookie into an
// Authorization: Bearer header for requests lacking one on safe or same-origin
// requests, blocking cross-origin unsafe requests to mitigate CSRF.
func SessionToBearerHTTP(client *Client) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if client != nil && r != nil && strings.TrimSpace(r.Header.Get(oidcHTTPHeaderAuthorization)) == "" {
				if isSafeOIDCHTTPMethod(r.Method) || !isCrossOriginOIDCHTTPRequest(r, client) {
					if sess, err := readOIDCHTTPSession(r, client, false); err == nil && sess != nil && sess.AccessToken != "" {
						cloned := r.Clone(r.Context())
						cloned.Header.Set(oidcHTTPHeaderAuthorization, oidcHTTPBearerPrefix+sess.AccessToken)
						r = cloned
					}
				}
			}
			if next != nil {
				next.ServeHTTP(w, r)
			}
		})
	}
}

func oidcHTTPCookieName(client *Client) string {
	if client == nil {
		return defaultCookieName
	}
	if name := strings.TrimSpace(client.cfg.CookieName); name != "" {
		return name
	}
	return defaultCookieName
}

func setOIDCHTTPSessionCookie(w http.ResponseWriter, client *Client, sealed string, expiresAt time.Time) {
	maxAge := max(int(time.Until(expiresAt).Seconds()), 0)
	//nolint:gosec // G124: Secure is enforced via client.cookieSecure for all HTTPS RedirectURLs; NewClient restricts non-HTTPS to loopback.
	http.SetCookie(w, &http.Cookie{
		Name:     oidcHTTPCookieName(client),
		Value:    sealed,
		Path:     "/",
		Domain:   client.cfg.CookieDomain,
		MaxAge:   maxAge,
		Secure:   client.cookieSecure,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
}

func clearOIDCHTTPSessionCookie(w http.ResponseWriter, client *Client) {
	//nolint:gosec // G124: Secure is enforced via client.cookieSecure for all HTTPS RedirectURLs; NewClient restricts non-HTTPS to loopback.
	http.SetCookie(w, &http.Cookie{
		Name:     oidcHTTPCookieName(client),
		Value:    "",
		Path:     "/",
		Domain:   client.cfg.CookieDomain,
		MaxAge:   -1,
		Secure:   client.cookieSecure,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
}

func readRawOIDCHTTPCookie(r *http.Request, client *Client) string {
	if r == nil || client == nil {
		return ""
	}
	cookie, err := r.Cookie(oidcHTTPCookieName(client))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(cookie.Value)
}

func readOIDCHTTPSession(r *http.Request, client *Client, allowExpired bool) (*Session, error) {
	rawCookie := readRawOIDCHTTPCookie(r, client)
	if rawCookie == "" {
		return nil, ErrSessionInvalid
	}
	return client.UnsealSessionCookie(r.Context(), rawCookie, allowExpired)
}

func isCrossOriginOIDCHTTPRequest(r *http.Request, client *Client) bool {
	if r == nil || client == nil {
		return false
	}
	redirectURL := client.cfg.RedirectURL
	if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
		return !isSameOriginHTTPURL(origin, redirectURL)
	}
	if sfs := strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")); sfs != "" {
		if !strings.EqualFold(sfs, "same-origin") && !strings.EqualFold(sfs, "none") {
			return true
		}
	}
	if referer := strings.TrimSpace(r.Header.Get("Referer")); referer != "" {
		return !isSameOriginHTTPURL(referer, redirectURL)
	}
	return false
}

// IsCrossOriginRequest reports whether r appears to come from a cross-origin browser context
// relative to client's configured RedirectURL.
func IsCrossOriginRequest(r *http.Request, client *Client) bool {
	return isCrossOriginOIDCHTTPRequest(r, client)
}

// PublicHookErrorMessage returns a sanitized client-facing message for an OnAuthenticated
// hook error, preserving explicit AppError.Message while redacting arbitrary internal errors.
func PublicHookErrorMessage(err error) string {
	return publicHookErrorMessage(err)
}

func publicHookErrorMessage(err error) string {
	var appErr *solumerrors.AppError
	if errors.As(err, &appErr) && strings.TrimSpace(appErr.Message) != "" {
		return appErr.Message
	}
	return "authentication rejected"
}

func isSafeOIDCHTTPMethod(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodTrace:
		return true
	default:
		return false
	}
}

func handleOIDCHTTPAuthorize(client *Client) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		nextTarget := q.Get("next")
		if nextTarget == "" {
			nextTarget = q.Get("redirect")
		}
		authURL, err := client.StartAuth(r.Context(), nextTarget)
		if err != nil {
			solumerrors.WriteCodeHTTP(w, http.StatusBadGateway, solumerrors.ECInternalError, "failed to initiate OIDC SSO", nil, "")
			return
		}
		if q.Get("mode") == httpFormatJSON || q.Get("format") == httpFormatJSON {
			httpx.WriteJSON(w, http.StatusOK, map[string]string{"authorize_url": authURL})
			return
		}
		http.Redirect(w, r, authURL, http.StatusFound)
	}
}

func handleOIDCHTTPGetCallback(client *Client, hook HTTPOnAuthenticatedHook) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if oauthErr := strings.TrimSpace(q.Get(oidcHTTPQueryError)); oauthErr != "" {
			status := http.StatusBadRequest
			errCode := solumerrors.ECBadRequest
			if oauthErr == "access_denied" {
				status = http.StatusForbidden
				errCode = solumerrors.ECForbidden
			}
			solumerrors.WriteCodeHTTP(w, status, errCode, "OIDC authorization declined or failed", nil, "")
			return
		}
		res, err := client.HandleCallback(r.Context(), q.Get(oidcHTTPQueryCode), q.Get(oidcHTTPQueryState))
		if err != nil {
			solumerrors.WriteCodeHTTP(w, http.StatusUnauthorized, solumerrors.ECUnauthorized, errMsgOIDCCallbackFailed, nil, "")
			return
		}
		if hook != nil {
			if hookErr := hook(r.Context(), r, res); hookErr != nil {
				client.DeleteSessionCookie(r.Context(), res.SealedCookie)
				solumerrors.WriteCodeHTTP(w, http.StatusForbidden, solumerrors.ECForbidden, publicHookErrorMessage(hookErr), nil, "")
				return
			}
		}
		setOIDCHTTPSessionCookie(w, client, res.SealedCookie, client.SessionCookieExpiresAt(res.Session))
		target := SanitizeRedirectTarget(res.RedirectAfter, client.cfg.PostLoginURL)
		//nolint:gosec // G710: target is constrained to a single-leading-slash relative path by SanitizeRedirectTarget.
		http.Redirect(w, r, target, http.StatusFound)
	}
}

func handleOIDCHTTPPostCallback(client *Client, hook HTTPOnAuthenticatedHook) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if isCrossOriginOIDCHTTPRequest(r, client) {
			solumerrors.WriteCodeHTTP(w, http.StatusForbidden, solumerrors.ECForbidden, "cross-origin callback rejected", nil, "")
			return
		}
		var body struct {
			Code  string `json:"code"`
			State string `json:"state"`
		}
		if r.Body == nil || json.NewDecoder(io.LimitReader(r.Body, maxOIDCCallbackBodyBytes)).Decode(&body) != nil {
			solumerrors.WriteCodeHTTP(w, http.StatusBadRequest, solumerrors.ECBadRequest, "invalid callback payload", nil, "")
			return
		}
		res, err := client.HandleCallback(r.Context(), body.Code, body.State)
		if err != nil {
			solumerrors.WriteCodeHTTP(w, http.StatusUnauthorized, solumerrors.ECUnauthorized, errMsgOIDCCallbackFailed, nil, "")
			return
		}
		if hook != nil {
			if hookErr := hook(r.Context(), r, res); hookErr != nil {
				client.DeleteSessionCookie(r.Context(), res.SealedCookie)
				solumerrors.WriteCodeHTTP(w, http.StatusForbidden, solumerrors.ECForbidden, publicHookErrorMessage(hookErr), nil, "")
				return
			}
		}
		setOIDCHTTPSessionCookie(w, client, res.SealedCookie, client.SessionCookieExpiresAt(res.Session))
		httpx.WriteJSON(w, http.StatusOK, map[string]any{
			"access_token":           res.Session.AccessToken,
			"token_type":             "Bearer",
			oidcHTTPJSONKeyExpiresAt: res.Session.ExpiresAt,
			"redirect_after":         res.RedirectAfter,
			oidcHTTPJSONKeyUser:      res.Session.UserInfo,
		})
	}
}

func handleOIDCHTTPGetLogout(client *Client) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var idTokenHint string
		if sess, err := readOIDCHTTPSession(r, client, false); err == nil && sess != nil {
			idTokenHint = sess.IDToken
		}
		if rawCookie := readRawOIDCHTTPCookie(r, client); rawCookie != "" {
			client.DeleteSessionCookie(r.Context(), rawCookie)
		}
		clearOIDCHTTPSessionCookie(w, client)
		logoutURL := client.EndSessionURL(r.Context(), idTokenHint, r.URL.Query().Get(oidcHTTPQueryPostLogoutRedirect))
		http.Redirect(w, r, logoutURL, http.StatusFound)
	}
}

func handleOIDCHTTPPostLogout(client *Client) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if isCrossOriginOIDCHTTPRequest(r, client) {
			solumerrors.WriteCodeHTTP(w, http.StatusForbidden, solumerrors.ECForbidden, "cross-origin logout rejected", nil, "")
			return
		}
		var idTokenHint string
		if sess, err := readOIDCHTTPSession(r, client, true); err == nil && sess != nil {
			idTokenHint = sess.IDToken
		}
		if rawCookie := readRawOIDCHTTPCookie(r, client); rawCookie != "" {
			client.DeleteSessionCookie(r.Context(), rawCookie)
		}
		clearOIDCHTTPSessionCookie(w, client)
		logoutURL := client.EndSessionURL(r.Context(), idTokenHint, r.URL.Query().Get(oidcHTTPQueryPostLogoutRedirect))
		httpx.WriteJSON(w, http.StatusOK, map[string]string{"logout_url": logoutURL})
	}
}

func handleOIDCHTTPPostRefresh(client *Client) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if isCrossOriginOIDCHTTPRequest(r, client) {
			solumerrors.WriteCodeHTTP(w, http.StatusForbidden, solumerrors.ECForbidden, "cross-origin refresh rejected", nil, "")
			return
		}
		oldCookie := readRawOIDCHTTPCookie(r, client)
		sess, err := readOIDCHTTPSession(r, client, true)
		if err != nil {
			solumerrors.WriteCodeHTTP(w, http.StatusUnauthorized, solumerrors.ECUnauthorized, "session cookie missing or invalid", nil, "")
			return
		}
		next, sealed, err := client.RefreshSession(r.Context(), sess)
		if err != nil {
			client.DeleteSessionCookie(r.Context(), oldCookie)
			clearOIDCHTTPSessionCookie(w, client)
			solumerrors.WriteCodeHTTP(w, http.StatusUnauthorized, solumerrors.ECUnauthorized, "failed to refresh session", nil, "")
			return
		}
		client.DeleteSessionCookie(r.Context(), oldCookie)
		setOIDCHTTPSessionCookie(w, client, sealed, client.SessionCookieExpiresAt(next))
		httpx.WriteJSON(w, http.StatusOK, map[string]any{
			oidcHTTPJSONKeyAuthenticated: true,
			oidcHTTPJSONKeyExpiresAt:     next.ExpiresAt,
			oidcHTTPJSONKeyUser:          next.UserInfo,
		})
	}
}

func handleOIDCHTTPMe(client *Client) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if sess, err := readOIDCHTTPSession(r, client, false); err == nil && sess != nil {
			httpx.WriteJSON(w, http.StatusOK, map[string]any{
				oidcHTTPJSONKeyAuthenticated: true,
				oidcHTTPJSONKeyExpiresAt:     sess.ExpiresAt,
				oidcHTTPJSONKeyUser:          sess.UserInfo,
			})
			return
		}
		if claims, ok := authmw.ClaimsFromContext(r.Context()); ok && claims != nil {
			httpx.WriteJSON(w, http.StatusOK, map[string]any{
				oidcHTTPJSONKeyAuthenticated: true,
				oidcHTTPJSONKeyUser: UserInfo{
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
		solumerrors.WriteCodeHTTP(w, http.StatusUnauthorized, solumerrors.ECUnauthorized, "not authenticated", nil, "")
	}
}
