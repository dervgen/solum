package oidcsso_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	solumerrors "github.com/dervgen/solum/core/errors"
	"github.com/dervgen/solum/server/authmw"
	"github.com/dervgen/solum/server/oidcsso"
	"github.com/golang-jwt/jwt/v5"
)

const (
	testHTTPSessionKeyHex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	testHTTPAppOrigin     = "https://app.example.com"
	testHTTPRedirectURL   = "https://app.example.com/api/v1/auth/passport/callback"
	testHTTPClientID      = "solum-test-client"
	testHTTPCookieName    = "test_oidc_session"
)

type mockOIDCProvider struct {
	server    *httptest.Server
	key       *rsa.PrivateKey
	nextNonce string
	mu        sync.Mutex
}

func newMockOIDCProvider(t *testing.T) *mockOIDCProvider {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	p := &mockOIDCProvider{key: key}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", p.handleDiscovery)
	mux.HandleFunc("GET /oauth/jwks", p.handleJWKS)
	mux.HandleFunc("POST /oauth/token", p.handleToken)
	mux.HandleFunc("GET /oauth/userinfo", p.handleUserInfo)
	p.server = httptest.NewServer(mux)
	t.Cleanup(func() {
		p.server.CloseClientConnections()
		p.server.Close()
	})
	return p
}

func (p *mockOIDCProvider) setNonce(nonce string) {
	p.mu.Lock()
	p.nextNonce = nonce
	p.mu.Unlock()
}

func (p *mockOIDCProvider) handleDiscovery(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{
		"issuer":                 p.server.URL,
		"authorization_endpoint": p.server.URL + "/oauth/authorize",
		"token_endpoint":         p.server.URL + "/oauth/token",
		"userinfo_endpoint":      p.server.URL + "/oauth/userinfo",
		"end_session_endpoint":   p.server.URL + "/oauth/logout",
		"jwks_uri":               p.server.URL + "/oauth/jwks",
	})
}

func (p *mockOIDCProvider) handleJWKS(w http.ResponseWriter, _ *http.Request) {
	eBytes := big.NewInt(int64(p.key.PublicKey.E)).Bytes()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"keys": []map[string]string{{
			"kty": "RSA",
			"kid": "test-kid-1",
			"use": "sig",
			"alg": "RS256",
			"n":   base64.RawURLEncoding.EncodeToString(p.key.N.Bytes()),
			"e":   base64.RawURLEncoding.EncodeToString(eBytes),
		}},
	})
}

func (p *mockOIDCProvider) signIDToken(nonce string) (string, error) {
	now := time.Now().UTC()
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"iss":                p.server.URL,
		"sub":                "user-42",
		"aud":                testHTTPClientID,
		"exp":                now.Add(time.Hour).Unix(),
		"iat":                now.Unix(),
		"nonce":              nonce,
		"preferred_username": "alice",
		"email":              "alice@example.com",
		"name":               "Alice Example",
		"role":               "admin",
		"org_id":             "org-1",
		"roles":              []string{"admin"},
	})
	tok.Header["kid"] = "test-kid-1"
	return tok.SignedString(p.key)
}

func (p *mockOIDCProvider) handleToken(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	grantType := r.Form.Get("grant_type")
	p.mu.Lock()
	nonce := p.nextNonce
	p.mu.Unlock()

	idToken, err := p.signIDToken(nonce)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	switch grantType {
	case "authorization_code":
		if r.Form.Get("code") == "" || r.Form.Get("code_verifier") == "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token":  "at-callback-1",
			"refresh_token": "rt-callback-1",
			"id_token":      idToken,
			"token_type":    "Bearer",
			"expires_in":    3600,
		})
	case "refresh_token":
		if r.Form.Get("refresh_token") == "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token":  "at-refreshed-2",
			"refresh_token": "rt-refreshed-2",
			"id_token":      idToken,
			"token_type":    "Bearer",
			"expires_in":    3600,
		})
	default:
		w.WriteHeader(http.StatusBadRequest)
	}
}

func (p *mockOIDCProvider) handleUserInfo(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"sub":                "user-42",
		"preferred_username": "alice",
		"email":              "alice@example.com",
		"name":               "Alice Example",
		"role":               "admin",
		"org_id":             "org-1",
		"roles":              []string{"admin"},
	})
}

func newTestOIDCHTTPClient(t *testing.T, idp *mockOIDCProvider) *oidcsso.Client {
	t.Helper()
	issuerURL := "https://idp.example.com"
	var httpClient *http.Client
	if idp != nil {
		issuerURL = idp.server.URL
		httpClient = idp.server.Client()
	}
	client, err := oidcsso.NewClient(oidcsso.Config{
		HTTPClient:    httpClient,
		IssuerURL:     issuerURL,
		ClientID:      testHTTPClientID,
		RedirectURL:   testHTTPRedirectURL,
		PostLoginURL:  "/home",
		PostLogoutURL: "/signed-out",
		CookieName:    testHTTPCookieName,
		SessionKeyHex: testHTTPSessionKeyHex,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	t.Cleanup(func() {
		client.Close()
		if httpClient != nil {
			httpClient.CloseIdleConnections()
		}
	})
	return client
}

func sealTestSession(t *testing.T, sess *oidcsso.Session) string {
	t.Helper()
	codec, err := oidcsso.NewSessionCodec(testHTTPSessionKeyHex, false)
	if err != nil {
		t.Fatalf("NewSessionCodec: %v", err)
	}
	sealed, err := codec.Seal(sess)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	return sealed
}

func findSessionCookie(t *testing.T, rec *httptest.ResponseRecorder) *http.Cookie {
	t.Helper()
	resp := rec.Result()
	defer resp.Body.Close()
	for _, c := range resp.Cookies() {
		if c.Name == testHTTPCookieName {
			return c
		}
	}
	return nil
}

func TestMountOIDCBFFHTTP_AuthConfig(t *testing.T) {
	// Nil mux and nil client must not panic.
	oidcsso.MountOIDCBFFHTTP(nil, oidcsso.HTTPBFFConfig{})
	oidcsso.MountOIDCRoutesHTTP(nil, "/auth", nil, oidcsso.HTTPRouteOptions{})

	idp := newMockOIDCProvider(t)
	client := newTestOIDCHTTPClient(t, idp)

	t.Run("with_oidc_and_default_base_path", func(t *testing.T) {
		mux := http.NewServeMux()
		oidcsso.MountOIDCBFFHTTP(mux, oidcsso.HTTPBFFConfig{
			OIDC:        client,
			PassportURL: "https://idp.example.com/",
			AuthEnabled: true,
		})

		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/auth/config", http.NoBody))
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d (%s)", rec.Code, rec.Body.String())
		}
		if got := rec.Header().Get("Cache-Control"); got != "no-store" {
			t.Fatalf("expected Cache-Control=no-store, got %q", got)
		}
		if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
			t.Fatalf("expected nosniff header, got %q", got)
		}

		var body map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("decode config: %v", err)
		}
		if body["passport_enabled"] != true || body["oidc_bff_enabled"] != true || body["auth_enabled"] != true {
			t.Fatalf("unexpected auth config booleans: %+v", body)
		}
		if body["issuer_url"] != "https://idp.example.com" {
			t.Fatalf("expected trimmed issuer_url, got %v", body["issuer_url"])
		}
		if body["bff_base_path"] != "/api/v1/auth/passport" {
			t.Fatalf("expected default bff_base_path, got %v", body["bff_base_path"])
		}
		if body["allow_local_login"] != false {
			t.Fatalf("expected allow_local_login=false, got %v", body["allow_local_login"])
		}
	})

	t.Run("without_oidc_jwt_only_and_custom_base_path", func(t *testing.T) {
		mux := http.NewServeMux()
		oidcsso.MountOIDCBFFHTTP(mux, oidcsso.HTTPBFFConfig{
			AuthConfig:  authmw.Config{JWTSecret: []byte("0123456789abcdef0123456789abcdef")},
			PassportURL: "https://idp.example.com",
			BasePath:    "/custom/sso/",
			AuthEnabled: true,
		})

		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/auth/config", http.NoBody))
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", rec.Code)
		}
		var body map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("decode config: %v", err)
		}
		if body["passport_enabled"] != true || body["oidc_bff_enabled"] != false {
			t.Fatalf("unexpected flags: %+v", body)
		}
		if body["bff_base_path"] != "/custom/sso" {
			t.Fatalf("expected normalized base path /custom/sso, got %v", body["bff_base_path"])
		}

		// OIDC routes must NOT be mounted when OIDC is nil.
		recAuth := httptest.NewRecorder()
		mux.ServeHTTP(recAuth, httptest.NewRequest(http.MethodGet, "/custom/sso/authorize", http.NoBody))
		if recAuth.Code != http.StatusNotFound {
			t.Fatalf("expected 404 when OIDC is nil, got %d", recAuth.Code)
		}
	})

	t.Run("auth_disabled", func(t *testing.T) {
		mux := http.NewServeMux()
		oidcsso.MountOIDCBFFHTTP(mux, oidcsso.HTTPBFFConfig{
			AuthEnabled: false,
		})

		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/auth/config", http.NoBody))
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", rec.Code)
		}
		var body map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("decode config: %v", err)
		}
		if body["passport_enabled"] != false || body["auth_enabled"] != false || body["oidc_bff_enabled"] != false {
			t.Fatalf("expected all auth flags false, got %+v", body)
		}
	})
}

func TestMountOIDCRoutesHTTP_AuthorizeRedirectAndJSON(t *testing.T) {
	idp := newMockOIDCProvider(t)
	client := newTestOIDCHTTPClient(t, idp)

	mux := http.NewServeMux()
	oidcsso.MountOIDCBFFHTTP(mux, oidcsso.HTTPBFFConfig{
		OIDC:        client,
		AuthEnabled: true,
	})

	t.Run("redirect_mode", func(t *testing.T) {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/auth/passport/authorize?next=/dashboard", http.NoBody))
		if rec.Code != http.StatusFound {
			t.Fatalf("expected 302 redirect, got %d (%s)", rec.Code, rec.Body.String())
		}
		loc := rec.Header().Get("Location")
		parsed, err := url.Parse(loc)
		if err != nil {
			t.Fatalf("parse redirect Location %q: %v", loc, err)
		}
		if !strings.HasPrefix(loc, idp.server.URL+"/oauth/authorize") {
			t.Fatalf("unexpected authorize URL: %q", loc)
		}
		q := parsed.Query()
		if q.Get("client_id") != testHTTPClientID || q.Get("code_challenge_method") != "S256" || q.Get("state") == "" || q.Get("nonce") == "" {
			t.Fatalf("missing expected OIDC PKCE params in %q", loc)
		}
	})

	t.Run("json_mode_via_mode_param", func(t *testing.T) {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/auth/passport/authorize?redirect=/projects&mode=json", http.NoBody))
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 JSON, got %d (%s)", rec.Code, rec.Body.String())
		}
		var body struct {
			AuthorizeURL string `json:"authorize_url"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("decode json: %v", err)
		}
		if !strings.HasPrefix(body.AuthorizeURL, idp.server.URL+"/oauth/authorize") {
			t.Fatalf("unexpected authorize_url: %q", body.AuthorizeURL)
		}
	})

	t.Run("json_mode_via_format_param", func(t *testing.T) {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/auth/passport/authorize?format=json", http.NoBody))
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 JSON, got %d", rec.Code)
		}
		var body struct {
			AuthorizeURL string `json:"authorize_url"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("decode json: %v", err)
		}
		if body.AuthorizeURL == "" {
			t.Fatal("expected non-empty authorize_url")
		}
	})

	t.Run("upstream_discovery_error_returns_502", func(t *testing.T) {
		brokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusServiceUnavailable)
		}))
		t.Cleanup(func() {
			brokenSrv.CloseClientConnections()
			brokenSrv.Close()
		})
		brokenClient, err := oidcsso.NewClient(oidcsso.Config{
			HTTPClient:    brokenSrv.Client(),
			IssuerURL:     brokenSrv.URL,
			ClientID:      testHTTPClientID,
			RedirectURL:   testHTTPRedirectURL,
			SessionKeyHex: testHTTPSessionKeyHex,
		})
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		t.Cleanup(func() {
			brokenClient.Close()
			brokenSrv.Client().CloseIdleConnections()
		})

		brokenMux := http.NewServeMux()
		oidcsso.MountOIDCRoutesHTTP(brokenMux, "/auth", brokenClient, oidcsso.HTTPRouteOptions{})

		rec := httptest.NewRecorder()
		brokenMux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/auth/authorize", http.NoBody))
		if rec.Code != http.StatusBadGateway {
			t.Fatalf("expected 502 on discovery failure, got %d (%s)", rec.Code, rec.Body.String())
		}
	})
}

func TestMountOIDCRoutesHTTP_CallbackAndRefresh(t *testing.T) {
	idp := newMockOIDCProvider(t)
	client := newTestOIDCHTTPClient(t, idp)

	var hookErr error
	var hookSubject string
	mux := http.NewServeMux()
	oidcsso.MountOIDCRoutesHTTP(mux, "/auth", client, oidcsso.HTTPRouteOptions{
		OnAuthenticated: func(_ context.Context, r *http.Request, res *oidcsso.CallbackResult) error {
			if r == nil || res == nil || res.Session == nil {
				return errors.New("missing callback arguments")
			}
			hookSubject = res.Session.UserInfo.Subject
			return hookErr
		},
	})

	startFlow := func(next string) (string, string) {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/auth/authorize?mode=json&next="+url.QueryEscape(next), http.NoBody))
		if rec.Code != http.StatusOK {
			t.Fatalf("authorize failed: %d %s", rec.Code, rec.Body.String())
		}
		var body struct {
			AuthorizeURL string `json:"authorize_url"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("decode authorize: %v", err)
		}
		u, err := url.Parse(body.AuthorizeURL)
		if err != nil {
			t.Fatalf("parse authorize_url: %v", err)
		}
		return u.Query().Get("state"), u.Query().Get("nonce")
	}

	t.Run("get_callback_oauth_error", func(t *testing.T) {
		recDenied := httptest.NewRecorder()
		mux.ServeHTTP(recDenied, httptest.NewRequest(http.MethodGet, "/auth/callback?error=access_denied", http.NoBody))
		if recDenied.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for access_denied, got %d", recDenied.Code)
		}

		recErr := httptest.NewRecorder()
		mux.ServeHTTP(recErr, httptest.NewRequest(http.MethodGet, "/auth/callback?error=server_error", http.NoBody))
		if recErr.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for generic oauth error, got %d", recErr.Code)
		}
	})

	t.Run("get_callback_success_sets_samesite_lax_httponly_cookie", func(t *testing.T) {
		hookErr = nil
		hookSubject = ""
		state, nonce := startFlow("/workspace")
		idp.setNonce(nonce)

		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/auth/callback?code=code-1&state="+url.QueryEscape(state), http.NoBody))
		if rec.Code != http.StatusFound {
			t.Fatalf("expected 302, got %d (%s)", rec.Code, rec.Body.String())
		}
		if got := rec.Header().Get("Location"); got != "/workspace" {
			t.Fatalf("expected redirect to /workspace, got %q", got)
		}
		if hookSubject != "user-42" {
			t.Fatalf("expected hook subject user-42, got %q", hookSubject)
		}
		cookie := findSessionCookie(t, rec)
		if cookie == nil || cookie.Value == "" {
			t.Fatal("expected sealed session cookie")
		}
		if !cookie.HttpOnly || !cookie.Secure || cookie.SameSite != http.SameSiteLaxMode || cookie.Path != "/" {
			t.Fatalf("unexpected cookie attributes: %+v", cookie)
		}
	})

	t.Run("get_callback_hook_rejection", func(t *testing.T) {
		hookErr = errors.New("tenant suspended")
		t.Cleanup(func() { hookErr = nil })
		state, nonce := startFlow("/workspace")
		idp.setNonce(nonce)

		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/auth/callback?code=code-2&state="+url.QueryEscape(state), http.NoBody))
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 on hook rejection, got %d (%s)", rec.Code, rec.Body.String())
		}
		if cookie := findSessionCookie(t, rec); cookie != nil {
			t.Fatalf("expected no session cookie on hook rejection, got %+v", cookie)
		}
	})

	t.Run("post_callback_and_refresh", func(t *testing.T) {
		hookErr = nil

		// Cross-origin POST /callback rejected.
		reqXOrigin := httptest.NewRequest(http.MethodPost, "/auth/callback", strings.NewReader(`{"code":"c","state":"s"}`))
		reqXOrigin.Header.Set("Origin", "https://evil.example")
		recXOrigin := httptest.NewRecorder()
		mux.ServeHTTP(recXOrigin, reqXOrigin)
		if recXOrigin.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for cross-origin POST callback, got %d", recXOrigin.Code)
		}

		// Invalid payload rejected.
		recBad := httptest.NewRecorder()
		mux.ServeHTTP(recBad, httptest.NewRequest(http.MethodPost, "/auth/callback", strings.NewReader("{bad")))
		if recBad.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for invalid JSON payload, got %d", recBad.Code)
		}

		// Valid same-origin POST /callback succeeds.
		state, nonce := startFlow("/console")
		idp.setNonce(nonce)
		payload := `{"code":"code-3","state":"` + state + `"}`
		reqPost := httptest.NewRequest(http.MethodPost, "/auth/callback", strings.NewReader(payload))
		reqPost.Header.Set("Origin", testHTTPAppOrigin)
		recPost := httptest.NewRecorder()
		mux.ServeHTTP(recPost, reqPost)
		if recPost.Code != http.StatusOK {
			t.Fatalf("expected 200 on POST callback, got %d (%s)", recPost.Code, recPost.Body.String())
		}
		var cbBody map[string]any
		if err := json.Unmarshal(recPost.Body.Bytes(), &cbBody); err != nil {
			t.Fatalf("decode POST callback response: %v", err)
		}
		if cbBody["access_token"] != "at-callback-1" || cbBody["token_type"] != "Bearer" || cbBody["redirect_after"] != "/console" {
			t.Fatalf("unexpected POST callback body: %+v", cbBody)
		}
		cookie := findSessionCookie(t, recPost)
		if cookie == nil || !cookie.HttpOnly || cookie.SameSite != http.SameSiteLaxMode {
			t.Fatalf("expected SameSite=Lax HttpOnly cookie, got %+v", cookie)
		}

		// Missing cookie on POST /refresh returns 401.
		reqRefNoCookie := httptest.NewRequest(http.MethodPost, "/auth/refresh", http.NoBody)
		reqRefNoCookie.Header.Set("Origin", testHTTPAppOrigin)
		recRefNoCookie := httptest.NewRecorder()
		mux.ServeHTTP(recRefNoCookie, reqRefNoCookie)
		if recRefNoCookie.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 for refresh without cookie, got %d", recRefNoCookie.Code)
		}

		// Cross-origin POST /refresh rejected.
		reqRefX := httptest.NewRequest(http.MethodPost, "/auth/refresh", http.NoBody)
		reqRefX.Header.Set("Origin", "https://evil.example")
		reqRefX.AddCookie(cookie)
		recRefX := httptest.NewRecorder()
		mux.ServeHTTP(recRefX, reqRefX)
		if recRefX.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for cross-origin refresh, got %d", recRefX.Code)
		}

		// Same-origin POST /refresh rotates session cookie.
		reqRef := httptest.NewRequest(http.MethodPost, "/auth/refresh", http.NoBody)
		reqRef.Header.Set("Origin", testHTTPAppOrigin)
		reqRef.AddCookie(cookie)
		recRef := httptest.NewRecorder()
		mux.ServeHTTP(recRef, reqRef)
		if recRef.Code != http.StatusOK {
			t.Fatalf("expected 200 for same-origin refresh, got %d (%s)", recRef.Code, recRef.Body.String())
		}
		refreshedCookie := findSessionCookie(t, recRef)
		if refreshedCookie == nil || refreshedCookie.Value == "" || !refreshedCookie.HttpOnly || refreshedCookie.SameSite != http.SameSiteLaxMode {
			t.Fatalf("expected refreshed SameSite=Lax HttpOnly cookie, got %+v", refreshedCookie)
		}
	})
}

func TestMountOIDCRoutesHTTP_MeUnauthAndAuth(t *testing.T) {
	client := newTestOIDCHTTPClient(t, nil)
	mux := http.NewServeMux()
	oidcsso.MountOIDCRoutesHTTP(mux, "/auth", client, oidcsso.HTTPRouteOptions{})

	t.Run("unauthenticated_returns_401", func(t *testing.T) {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/auth/me", http.NoBody))
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401, got %d (%s)", rec.Code, rec.Body.String())
		}
		var env solumerrors.Envelope
		if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
			t.Fatalf("decode error envelope: %v", err)
		}
		if env.Error.Code != solumerrors.ECUnauthorized {
			t.Fatalf("expected %s, got %q", solumerrors.ECUnauthorized, env.Error.Code)
		}
	})

	t.Run("expired_session_cookie_returns_401", func(t *testing.T) {
		expired := sealTestSession(t, &oidcsso.Session{
			ExpiresAt:   time.Now().UTC().Add(-time.Minute),
			AccessToken: "at-expired",
			UserInfo:    oidcsso.UserInfo{Subject: "user-expired"},
		})
		req := httptest.NewRequest(http.MethodGet, "/auth/me", http.NoBody)
		req.AddCookie(&http.Cookie{Name: testHTTPCookieName, Value: expired})
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 for expired cookie, got %d", rec.Code)
		}
	})

	t.Run("authenticated_via_session_cookie", func(t *testing.T) {
		exp := time.Now().UTC().Add(30 * time.Minute).Truncate(time.Second)
		sealed := sealTestSession(t, &oidcsso.Session{
			ExpiresAt:   exp,
			AccessToken: "at-valid-cookie",
			UserInfo: oidcsso.UserInfo{
				Subject:  "user-99",
				Username: "bob",
				Email:    "bob@example.com",
				Role:     "editor",
				OrgID:    "org-9",
				Roles:    []string{"editor"},
			},
		})
		req := httptest.NewRequest(http.MethodGet, "/auth/me", http.NoBody)
		req.AddCookie(&http.Cookie{Name: testHTTPCookieName, Value: sealed})
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d (%s)", rec.Code, rec.Body.String())
		}
		var body struct {
			ExpiresAt     time.Time        `json:"expires_at"`
			User          oidcsso.UserInfo `json:"user"`
			Authenticated bool             `json:"authenticated"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("decode /me: %v", err)
		}
		if !body.Authenticated || body.User.Subject != "user-99" || body.User.Email != "bob@example.com" || !body.ExpiresAt.Equal(exp) {
			t.Fatalf("unexpected /me body: %+v", body)
		}
	})

	t.Run("authenticated_via_context_claims_fallback", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/auth/me", http.NoBody)
		ctx := authmw.WithClaims(req.Context(), &authmw.Claims{
			Subject:  "jwt-user-7",
			Username: "carol",
			Email:    "carol@example.com",
			Role:     "viewer",
			OrgID:    "org-7",
			Roles:    []string{"viewer"},
		})
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req.WithContext(ctx))
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d (%s)", rec.Code, rec.Body.String())
		}
		var body struct {
			User          oidcsso.UserInfo `json:"user"`
			Authenticated bool             `json:"authenticated"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("decode /me claims: %v", err)
		}
		if !body.Authenticated || body.User.Subject != "jwt-user-7" || body.User.Username != "carol" || body.User.OrgID != "org-7" {
			t.Fatalf("unexpected /me claims body: %+v", body)
		}
	})
}

func TestMountOIDCRoutesHTTP_LogoutGet405VsPost(t *testing.T) {
	idp := newMockOIDCProvider(t)
	client := newTestOIDCHTTPClient(t, idp)

	sealed := sealTestSession(t, &oidcsso.Session{
		ExpiresAt:   time.Now().UTC().Add(time.Hour),
		AccessToken: "at-logout",
		IDToken:     "id-token-hint-value",
		UserInfo:    oidcsso.UserInfo{Subject: "user-42"},
	})

	t.Run("default_disallows_get_logout_with_405", func(t *testing.T) {
		mux := http.NewServeMux()
		oidcsso.MountOIDCRoutesHTTP(mux, "/auth", client, oidcsso.HTTPRouteOptions{AllowGetLogout: false})

		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/auth/logout", http.NoBody))
		if rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("expected 405 Method Not Allowed, got %d (%s)", rec.Code, rec.Body.String())
		}
		if got := rec.Header().Get("Allow"); got != http.MethodPost {
			t.Fatalf("expected Allow=POST header, got %q", got)
		}
		var env solumerrors.Envelope
		if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
			t.Fatalf("decode 405 envelope: %v", err)
		}
		if env.Error.Code != solumerrors.ECBadRequest || env.Error.Message != "use POST /logout" {
			t.Fatalf("unexpected 405 error envelope: %+v", env)
		}
	})

	t.Run("post_logout_blocks_cross_origin_csrf", func(t *testing.T) {
		mux := http.NewServeMux()
		oidcsso.MountOIDCRoutesHTTP(mux, "/auth", client, oidcsso.HTTPRouteOptions{})

		cases := []struct {
			name   string
			header string
			value  string
		}{
			{name: "cross_origin_header", header: "Origin", value: "https://evil.example"},
			{name: "cross_site_fetch_metadata", header: "Sec-Fetch-Site", value: "cross-site"},
			{name: "cross_origin_referer", header: "Referer", value: "https://evil.example/logout"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				req := httptest.NewRequest(http.MethodPost, "/auth/logout", http.NoBody)
				req.Header.Set(tc.header, tc.value)
				req.AddCookie(&http.Cookie{Name: testHTTPCookieName, Value: sealed})
				rec := httptest.NewRecorder()
				mux.ServeHTTP(rec, req)
				if rec.Code != http.StatusForbidden {
					t.Fatalf("expected 403 for %s, got %d (%s)", tc.name, rec.Code, rec.Body.String())
				}
				if cookie := findSessionCookie(t, rec); cookie != nil {
					t.Fatalf("cookie must not be cleared on rejected CSRF logout: %+v", cookie)
				}
			})
		}
	})

	t.Run("post_logout_same_origin_clears_cookie_and_returns_url", func(t *testing.T) {
		mux := http.NewServeMux()
		oidcsso.MountOIDCRoutesHTTP(mux, "/auth", client, oidcsso.HTTPRouteOptions{})

		req := httptest.NewRequest(http.MethodPost, "/auth/logout?post_logout_redirect_uri=/bye", http.NoBody)
		req.Header.Set("Origin", testHTTPAppOrigin)
		req.AddCookie(&http.Cookie{Name: testHTTPCookieName, Value: sealed})
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 on POST logout, got %d (%s)", rec.Code, rec.Body.String())
		}

		var body struct {
			LogoutURL string `json:"logout_url"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("decode logout response: %v", err)
		}
		parsed, err := url.Parse(body.LogoutURL)
		if err != nil {
			t.Fatalf("parse logout_url %q: %v", body.LogoutURL, err)
		}
		if parsed.Query().Get("id_token_hint") != "id-token-hint-value" {
			t.Fatalf("expected id_token_hint in logout_url, got %q", body.LogoutURL)
		}
		if parsed.Query().Get("post_logout_redirect_uri") != "/bye" {
			t.Fatalf("expected post_logout_redirect_uri=/bye, got %q", body.LogoutURL)
		}

		cleared := findSessionCookie(t, rec)
		if cleared == nil || cleared.MaxAge >= 0 || !cleared.HttpOnly || cleared.SameSite != http.SameSiteLaxMode {
			t.Fatalf("expected cleared SameSite=Lax HttpOnly cookie, got %+v", cleared)
		}
	})

	t.Run("allow_get_logout_redirects_and_clears_cookie", func(t *testing.T) {
		mux := http.NewServeMux()
		oidcsso.MountOIDCRoutesHTTP(mux, "/auth", client, oidcsso.HTTPRouteOptions{AllowGetLogout: true})

		req := httptest.NewRequest(http.MethodGet, "/auth/logout?post_logout_redirect_uri=/goodbye", http.NoBody)
		req.AddCookie(&http.Cookie{Name: testHTTPCookieName, Value: sealed})
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusFound {
			t.Fatalf("expected 302 on GET logout when enabled, got %d", rec.Code)
		}
		if !strings.Contains(rec.Header().Get("Location"), "post_logout_redirect_uri=%2Fgoodbye") {
			t.Fatalf("unexpected logout redirect Location: %q", rec.Header().Get("Location"))
		}
		cleared := findSessionCookie(t, rec)
		if cleared == nil || cleared.MaxAge >= 0 || !cleared.HttpOnly || cleared.SameSite != http.SameSiteLaxMode {
			t.Fatalf("expected cleared SameSite=Lax HttpOnly cookie, got %+v", cleared)
		}
	})
}

func TestSessionToBearerHTTP_SameOriginVsCrossOriginCSRF(t *testing.T) {
	client := newTestOIDCHTTPClient(t, nil)
	sealed := sealTestSession(t, &oidcsso.Session{
		ExpiresAt:   time.Now().UTC().Add(time.Hour),
		AccessToken: "at-promoted-secret",
		UserInfo:    oidcsso.UserInfo{Subject: "user-42"},
	})
	expired := sealTestSession(t, &oidcsso.Session{
		ExpiresAt:   time.Now().UTC().Add(-time.Minute),
		AccessToken: "at-expired-secret",
		UserInfo:    oidcsso.UserInfo{Subject: "user-42"},
	})

	run := func(c *oidcsso.Client, req *http.Request) string {
		var gotAuth string
		mw := oidcsso.SessionToBearerHTTP(c)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotAuth = r.Header.Get("Authorization")
			w.WriteHeader(http.StatusOK)
		}))
		rec := httptest.NewRecorder()
		mw.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected downstream 200, got %d", rec.Code)
		}
		return gotAuth
	}

	t.Run("safe_get_promotes_even_with_cross_origin_header", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/items", http.NoBody)
		req.Header.Set("Origin", "https://other.example")
		req.AddCookie(&http.Cookie{Name: testHTTPCookieName, Value: sealed})
		if got := run(client, req); got != "Bearer at-promoted-secret" {
			t.Fatalf("expected promoted Bearer token on GET, got %q", got)
		}
	})

	t.Run("unsafe_post_same_origin_promotes", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/items", http.NoBody)
		req.Header.Set("Origin", testHTTPAppOrigin)
		req.AddCookie(&http.Cookie{Name: testHTTPCookieName, Value: sealed})
		if got := run(client, req); got != "Bearer at-promoted-secret" {
			t.Fatalf("expected promoted Bearer token on same-origin POST, got %q", got)
		}
	})

	t.Run("unsafe_post_without_origin_headers_promotes", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/items", http.NoBody)
		req.AddCookie(&http.Cookie{Name: testHTTPCookieName, Value: sealed})
		if got := run(client, req); got != "Bearer at-promoted-secret" {
			t.Fatalf("expected promoted Bearer token on POST without Origin, got %q", got)
		}
	})

	t.Run("unsafe_post_cross_origin_header_blocked", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/items", http.NoBody)
		req.Header.Set("Origin", "https://evil.example")
		req.AddCookie(&http.Cookie{Name: testHTTPCookieName, Value: sealed})
		if got := run(client, req); got != "" {
			t.Fatalf("expected CSRF block on cross-origin POST, got Authorization=%q", got)
		}
	})

	t.Run("unsafe_delete_cross_site_sec_fetch_site_blocked", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodDelete, "/api/items/1", http.NoBody)
		req.Header.Set("Sec-Fetch-Site", "cross-site")
		req.AddCookie(&http.Cookie{Name: testHTTPCookieName, Value: sealed})
		if got := run(client, req); got != "" {
			t.Fatalf("expected CSRF block on Sec-Fetch-Site=cross-site DELETE, got Authorization=%q", got)
		}
	})

	t.Run("unsafe_put_cross_origin_referer_blocked", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPut, "/api/items/1", http.NoBody)
		req.Header.Set("Referer", "https://evil.example/form")
		req.AddCookie(&http.Cookie{Name: testHTTPCookieName, Value: sealed})
		if got := run(client, req); got != "" {
			t.Fatalf("expected CSRF block on cross-origin Referer PUT, got Authorization=%q", got)
		}
	})

	t.Run("existing_authorization_header_preserved", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/items", http.NoBody)
		req.Header.Set("Authorization", "Bearer caller-supplied-token")
		req.AddCookie(&http.Cookie{Name: testHTTPCookieName, Value: sealed})
		if got := run(client, req); got != "Bearer caller-supplied-token" {
			t.Fatalf("expected existing Authorization preserved, got %q", got)
		}
	})

	t.Run("expired_session_not_promoted", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/items", http.NoBody)
		req.AddCookie(&http.Cookie{Name: testHTTPCookieName, Value: expired})
		if got := run(client, req); got != "" {
			t.Fatalf("expected expired cookie not promoted, got %q", got)
		}
	})

	t.Run("nil_client_passes_through", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/items", http.NoBody)
		req.AddCookie(&http.Cookie{Name: testHTTPCookieName, Value: sealed})
		if got := run(nil, req); got != "" {
			t.Fatalf("expected empty Authorization with nil client, got %q", got)
		}
	})
}
