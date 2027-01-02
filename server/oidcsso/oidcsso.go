// Package oidcsso provides a shared OIDC Authorization Code + PKCE (S256)
// client, atomic single-use state store, and AES-256-GCM encrypted HttpOnly
// session cookies for Go web applications.
package oidcsso

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/sync/singleflight"

	"github.com/dervgen/solum/core/authcontract"
	"github.com/dervgen/solum/core/netguard"
	"github.com/dervgen/solum/server/authmw"
)

const (
	defaultDiscoveryTTL = 5 * time.Minute
	defaultStateTTL     = 5 * time.Minute
	defaultSessionTTL   = 12 * time.Hour
	defaultHTTPTimeout  = 10 * time.Second
	defaultCookieName   = "solum_oidc_session"
	maxResponseBytes    = 1 << 20 // 1 MiB
)

var (
	// ErrInvalidConfig indicates missing or malformed OIDC client configuration.
	ErrInvalidConfig = errors.New("oidcsso: invalid configuration")
	// ErrInvalidState indicates a missing, expired, or already-consumed OAuth state parameter.
	ErrInvalidState = authcontract.ErrInvalidState
	// ErrTokenExchange indicates failure exchanging an authorization code or refreshing tokens.
	ErrTokenExchange = errors.New("oidcsso: token exchange failed")
	// ErrIDTokenInvalid indicates failed signature, issuer, audience, expiry, or nonce validation.
	ErrIDTokenInvalid = errors.New("oidcsso: invalid id_token")
	// ErrSessionInvalid indicates a missing, tampered, or expired session cookie.
	ErrSessionInvalid = errors.New("oidcsso: invalid or expired session")
)

// Config configures the shared OIDC Authorization Code + PKCE SSO client.
type Config struct {
	HTTPClient        *http.Client
	StateStore        StateStore
	SessionStore      SessionKVStore
	JWKS              *authmw.JWKSCache
	IssuerURL         string
	ClientID          string
	ClientSecret      string
	RedirectURL       string
	PostLoginURL      string
	PostLogoutURL     string
	CookieName        string
	CookieDomain      string
	SessionKeyHex     string
	Scopes            []string
	StateTTL          time.Duration
	SessionTTL        time.Duration
	DiscoveryTTL      time.Duration
	CookieSecure      bool
	AllowEphemeralKey bool
}

// DiscoveryMetadata caches essential OIDC Provider endpoints from
// /.well-known/openid-configuration.
type DiscoveryMetadata struct {
	FetchedAt             time.Time
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	UserInfoEndpoint      string `json:"userinfo_endpoint"`
	EndSessionEndpoint    string `json:"end_session_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
}

// UserInfo represents authenticated user claims derived from OIDC ID token
// and/or Passport /oauth/userinfo.
type UserInfo struct {
	Subject  string   `json:"sub"`
	Username string   `json:"preferred_username,omitempty"`
	Email    string   `json:"email,omitempty"`
	Name     string   `json:"name,omitempty"`
	Role     string   `json:"role,omitempty"`
	OrgID    string   `json:"org_id,omitempty"`
	Roles    []string `json:"roles,omitempty"`
	Groups   []string `json:"groups,omitempty"`
}

// CallbackResult contains the sealed browser session and post-login redirect target.
type CallbackResult struct {
	Session       *Session
	SealedCookie  string
	RedirectAfter string
}

// Client executes OIDC discovery, PKCE S256 authorization redirects, atomic
// callback exchanges, session sealing/unsealing, and refresh/logout URL building.
type Client struct {
	httpClient   *http.Client
	stateStore   StateStore
	codec        *SessionCodec
	jwks         *authmw.JWKSCache
	disc         *DiscoveryMetadata
	jwksURI      string
	discFlight   singleflight.Group
	cfg          Config
	discMu       sync.RWMutex
	jwksMu       sync.Mutex
	ownsJWKS     bool
	cookieSecure bool
}

// NewClient validates cfg and creates an OIDC SSO Client without spawning background goroutines.
func NewClient(cfg Config) (*Client, error) {
	cfg.IssuerURL = strings.TrimRight(strings.TrimSpace(cfg.IssuerURL), "/")
	cfg.ClientID = strings.TrimSpace(cfg.ClientID)
	cfg.RedirectURL = strings.TrimSpace(cfg.RedirectURL)
	if cfg.IssuerURL == "" || cfg.ClientID == "" || cfg.RedirectURL == "" {
		return nil, fmt.Errorf("issuer_url, client_id, and redirect_url are required: %w", ErrInvalidConfig)
	}
	if err := validateEndpointURL(cfg.IssuerURL); err != nil {
		return nil, fmt.Errorf("issuer_url: %w", err)
	}
	if err := validateEndpointURL(cfg.RedirectURL); err != nil {
		return nil, fmt.Errorf("redirect_url: %w", err)
	}

	applyConfigDefaults(&cfg)
	codec, err := NewSessionCodec(cfg.SessionKeyHex, cfg.AllowEphemeralKey)
	if err != nil {
		return nil, err
	}

	store := cfg.StateStore
	if store == nil {
		store = NewMemoryStateStore()
	}

	cookieSecure := cfg.CookieSecure || strings.HasPrefix(strings.ToLower(cfg.RedirectURL), "https://")
	return &Client{
		httpClient:   cfg.HTTPClient,
		stateStore:   store,
		codec:        codec,
		jwks:         cfg.JWKS,
		cfg:          cfg,
		cookieSecure: cookieSecure,
	}, nil
}

// Close releases any internally constructed JWKS cache background goroutine.
func (c *Client) Close() {
	c.jwksMu.Lock()
	jwks := c.jwks
	owns := c.ownsJWKS
	c.jwks = nil
	c.ownsJWKS = false
	c.jwksMu.Unlock()
	if owns && jwks != nil {
		if closeErr := jwks.Close(); closeErr != nil {
			return
		}
	}
}

func applyConfigDefaults(cfg *Config) {
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = netguard.NewSafeHTTPClient(defaultHTTPTimeout, netguard.Policy{AllowPrivate: true})
	}
	if cfg.StateTTL <= 0 {
		cfg.StateTTL = defaultStateTTL
	}
	if cfg.SessionTTL <= 0 {
		cfg.SessionTTL = defaultSessionTTL
	}
	if cfg.DiscoveryTTL <= 0 {
		cfg.DiscoveryTTL = defaultDiscoveryTTL
	}
	if strings.TrimSpace(cfg.CookieName) == "" {
		cfg.CookieName = defaultCookieName
	}
	if strings.TrimSpace(cfg.PostLoginURL) == "" {
		cfg.PostLoginURL = "/"
	}
	if strings.TrimSpace(cfg.PostLogoutURL) == "" {
		cfg.PostLogoutURL = "/"
	}
	if len(cfg.Scopes) == 0 {
		cfg.Scopes = []string{"openid", "profile", "email", "groups", "offline_access"}
	} else {
		cp := make([]string, len(cfg.Scopes))
		copy(cp, cfg.Scopes)
		cfg.Scopes = cp
	}
}

var discoveryNetguardPolicy = netguard.Policy{AllowPrivate: true}

func validateDiscoveryEndpoint(name, raw string) error {
	if err := netguard.ValidateURL(raw, discoveryNetguardPolicy); err != nil {
		return fmt.Errorf("discovery %s: %w: %w", name, err, ErrInvalidConfig)
	}
	if err := validateEndpointURL(raw); err != nil {
		return fmt.Errorf("discovery %s: %w", name, err)
	}
	return nil
}

func validateEndpointURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || !u.IsAbs() || u.Hostname() == "" {
		return fmt.Errorf("invalid URL %q: %w", raw, ErrInvalidConfig)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme == "https" {
		return nil
	}
	if scheme == "http" {
		host := strings.ToLower(u.Hostname())
		if host == "127.0.0.1" || host == "::1" || host == "localhost" {
			return nil
		}
	}
	return fmt.Errorf("URL %q must use https or loopback http: %w", raw, ErrInvalidConfig)
}

// SanitizeRedirectTarget constrains post-login/logout targets to safe relative
// paths starting with a single "/" (blocking open redirects like //evil.com,
// backslash prefixes, and ASCII control characters). Both target and fallback
// are validated so an untrusted fallback can never introduce an open redirect.
func SanitizeRedirectTarget(target, fallback string) string {
	cleanFallback := "/"
	if fb := strings.TrimSpace(fallback); isSafeRelativeRedirect(fb) {
		cleanFallback = fb
	}
	t := strings.TrimSpace(target)
	if !isSafeRelativeRedirect(t) {
		return cleanFallback
	}
	return t
}

func isSafeRelativeRedirect(s string) bool {
	if s == "" || !strings.HasPrefix(s, "/") || strings.HasPrefix(s, "//") || strings.HasPrefix(s, "/\\") {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return false
		}
	}
	return true
}

// Discovery fetches (with in-memory caching and singleflight coalescing) OIDC metadata.
func (c *Client) Discovery(ctx context.Context) (*DiscoveryMetadata, error) {
	c.discMu.RLock()
	cached := c.disc
	c.discMu.RUnlock()
	if cached != nil && time.Since(cached.FetchedAt) < c.cfg.DiscoveryTTL {
		return cached, nil
	}

	// Decouple shared discovery HTTP fetch from caller 1's cancellation via DoChan + WithoutCancel
	// while still honoring the current caller's ctx cancellation/deadline.
	timeout := 15 * time.Second
	if c.httpClient != nil && c.httpClient.Timeout > 0 {
		timeout = c.httpClient.Timeout
	}
	ch := c.discFlight.DoChan("oidc-discovery", func() (any, error) {
		c.discMu.RLock()
		again := c.disc
		c.discMu.RUnlock()
		if again != nil && time.Since(again.FetchedAt) < c.cfg.DiscoveryTTL {
			return again, nil
		}
		fetchCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
		defer cancel()
		doc, fetchErr := c.fetchDiscovery(fetchCtx)
		if fetchErr != nil {
			return nil, fetchErr
		}
		c.discMu.Lock()
		c.disc = doc
		c.discMu.Unlock()
		return doc, nil
	})

	var v any
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case res := <-ch:
		if res.Err != nil {
			return nil, res.Err
		}
		v = res.Val
	}
	doc, ok := v.(*DiscoveryMetadata)
	if !ok {
		return nil, fmt.Errorf("unexpected discovery metadata type %T", v)
	}
	return doc, nil
}

func (c *Client) fetchDiscovery(ctx context.Context) (*DiscoveryMetadata, error) {
	discURL := c.cfg.IssuerURL + "/.well-known/openid-configuration"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, discURL, http.NoBody)
	if err != nil {
		return nil, fmt.Errorf("build discovery request: %w", err)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch discovery metadata: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return nil, fmt.Errorf("read discovery metadata: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("discovery endpoint returned HTTP %d", resp.StatusCode)
	}
	var doc DiscoveryMetadata
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("decode discovery metadata: %w", err)
	}
	if strings.TrimRight(doc.Issuer, "/") != c.cfg.IssuerURL {
		return nil, fmt.Errorf("discovery issuer %q mismatch (expected %q): %w", doc.Issuer, c.cfg.IssuerURL, ErrInvalidConfig)
	}
	if doc.AuthorizationEndpoint == "" || doc.TokenEndpoint == "" || doc.JWKSURI == "" {
		return nil, fmt.Errorf("discovery metadata missing required OIDC endpoints: %w", ErrInvalidConfig)
	}
	if err := validateDiscoveryEndpoint("authorization_endpoint", doc.AuthorizationEndpoint); err != nil {
		return nil, err
	}
	if err := validateDiscoveryEndpoint("token_endpoint", doc.TokenEndpoint); err != nil {
		return nil, err
	}
	if err := validateDiscoveryEndpoint("jwks_uri", doc.JWKSURI); err != nil {
		return nil, err
	}
	if strings.TrimSpace(doc.UserInfoEndpoint) != "" {
		if err := validateDiscoveryEndpoint("userinfo_endpoint", doc.UserInfoEndpoint); err != nil {
			return nil, err
		}
	}
	if strings.TrimSpace(doc.EndSessionEndpoint) != "" {
		if err := validateDiscoveryEndpoint("end_session_endpoint", doc.EndSessionEndpoint); err != nil {
			return nil, err
		}
	}
	doc.FetchedAt = time.Now().UTC()
	return &doc, nil
}

// StartAuth generates CSPRNG state, nonce, and PKCE S256 verifier, persists state
// atomically, and builds the Passport authorization redirect URL.
func (c *Client) StartAuth(ctx context.Context, redirectAfter string) (string, error) {
	disc, err := c.Discovery(ctx)
	if err != nil {
		return "", err
	}
	state, err := randomURLSafeToken(32)
	if err != nil {
		return "", fmt.Errorf("generate oauth state: %w", err)
	}
	nonce, err := randomURLSafeToken(32)
	if err != nil {
		return "", fmt.Errorf("generate oidc nonce: %w", err)
	}
	verifier, err := randomURLSafeToken(48)
	if err != nil {
		return "", fmt.Errorf("generate pkce verifier: %w", err)
	}

	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	safeAfter := SanitizeRedirectTarget(redirectAfter, c.cfg.PostLoginURL)

	record := AuthState{
		CodeVerifier:  verifier,
		Nonce:         nonce,
		RedirectAfter: safeAfter,
		ExpiresAt:     time.Now().UTC().Add(c.cfg.StateTTL),
	}
	if saveErr := c.stateStore.Save(ctx, state, record, c.cfg.StateTTL); saveErr != nil {
		return "", fmt.Errorf("persist oauth state: %w", saveErr)
	}

	u, err := url.Parse(disc.AuthorizationEndpoint)
	if err != nil {
		return "", fmt.Errorf("parse authorization_endpoint: %w", err)
	}
	q := u.Query()
	q.Set("response_type", "code")
	q.Set("client_id", c.cfg.ClientID)
	q.Set("redirect_uri", c.cfg.RedirectURL)
	q.Set("scope", strings.Join(c.cfg.Scopes, " "))
	q.Set("state", state)
	q.Set("nonce", nonce)
	q.Set("code_challenge", challenge)
	q.Set("code_challenge_method", "S256")
	u.RawQuery = q.Encode()
	return u.String(), nil
}

type tokenEndpointResponse struct {
	AccessToken      string `json:"access_token"`
	RefreshToken     string `json:"refresh_token"`
	IDToken          string `json:"id_token"`
	TokenType        string `json:"token_type"`
	Error            string `json:"error"`
	ErrorDescription string `json:"error_description"`
	ExpiresIn        int    `json:"expires_in"`
}

// HandleCallback atomically consumes state, exchanges the authorization code with PKCE
// code_verifier, validates any returned id_token signature/nonce, enriches UserInfo,
// and returns the sealed encrypted browser session.
func (c *Client) HandleCallback(ctx context.Context, code, state string) (*CallbackResult, error) {
	if strings.TrimSpace(code) == "" || strings.TrimSpace(state) == "" {
		return nil, fmt.Errorf("code and state are required: %w", ErrInvalidState)
	}
	authState, err := c.stateStore.Consume(ctx, state)
	if err != nil {
		return nil, err
	}

	disc, err := c.Discovery(ctx)
	if err != nil {
		return nil, err
	}

	tokResp, err := c.exchangeAuthorizationCode(ctx, disc.TokenEndpoint, code, authState.CodeVerifier)
	if err != nil {
		return nil, err
	}

	var idUser UserInfo
	hasIDToken := strings.TrimSpace(tokResp.IDToken) != ""
	if slices.Contains(c.cfg.Scopes, "openid") && !hasIDToken {
		return nil, fmt.Errorf("missing required id_token for openid scope: %w", ErrIDTokenInvalid)
	}
	if hasIDToken {
		verifiedUser, idErr := c.verifyIDToken(ctx, disc, tokResp.IDToken, authState.Nonce, true)
		if idErr != nil {
			return nil, idErr
		}
		idUser = *verifiedUser
	}

	userInfo := idUser
	if disc.UserInfoEndpoint != "" {
		fetched, uiErr := c.fetchUserInfo(ctx, disc.UserInfoEndpoint, tokResp.AccessToken)
		if uiErr != nil {
			if !hasIDToken {
				return nil, fmt.Errorf("fetch userinfo without id_token: %w: %w", uiErr, ErrTokenExchange)
			}
		} else if fetched != nil {
			if hasIDToken && idUser.Subject != "" && fetched.Subject != "" && fetched.Subject != idUser.Subject {
				return nil, fmt.Errorf("userinfo subject mismatch: %w", ErrIDTokenInvalid)
			}
			mergeUserInfo(&userInfo, fetched)
		}
	}
	if strings.TrimSpace(userInfo.Subject) == "" {
		return nil, fmt.Errorf("missing subject claim from token and userinfo: %w", ErrIDTokenInvalid)
	}

	now := time.Now().UTC()
	ttl := c.cfg.SessionTTL
	if tokResp.ExpiresIn > 0 {
		tokenDur := time.Duration(tokResp.ExpiresIn) * time.Second
		if tokenDur < ttl {
			ttl = tokenDur
		}
	}

	sess := &Session{
		ExpiresAt:    now.Add(ttl),
		UserInfo:     userInfo,
		AccessToken:  tokResp.AccessToken,
		RefreshToken: tokResp.RefreshToken,
		IDToken:      tokResp.IDToken,
	}
	sealed, err := c.sealSessionCookie(ctx, sess)
	if err != nil {
		return nil, err
	}
	return &CallbackResult{
		Session:       sess,
		SealedCookie:  sealed,
		RedirectAfter: SanitizeRedirectTarget(authState.RedirectAfter, c.cfg.PostLoginURL),
	}, nil
}

func (c *Client) exchangeAuthorizationCode(ctx context.Context, tokenEndpoint, code, verifier string) (*tokenEndpointResponse, error) {
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {c.cfg.RedirectURL},
		"client_id":     {c.cfg.ClientID},
		"code_verifier": {verifier},
	}
	if c.cfg.ClientSecret != "" {
		form.Set("client_secret", c.cfg.ClientSecret)
	}
	return c.postTokenForm(ctx, tokenEndpoint, form)
}

// RefreshSession exchanges a refresh_token for fresh OIDC tokens and re-seals the session cookie.
func (c *Client) RefreshSession(ctx context.Context, current *Session) (*Session, string, error) {
	if current == nil || strings.TrimSpace(current.RefreshToken) == "" {
		return nil, "", fmt.Errorf("refresh token not available: %w", ErrSessionInvalid)
	}
	disc, err := c.Discovery(ctx)
	if err != nil {
		return nil, "", err
	}
	form := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {current.RefreshToken},
		"client_id":     {c.cfg.ClientID},
	}
	if c.cfg.ClientSecret != "" {
		form.Set("client_secret", c.cfg.ClientSecret)
	}
	tokResp, err := c.postTokenForm(ctx, disc.TokenEndpoint, form)
	if err != nil {
		return nil, "", err
	}
	ttl := c.cfg.SessionTTL
	if tokResp.ExpiresIn > 0 {
		d := time.Duration(tokResp.ExpiresIn) * time.Second
		if d < ttl {
			ttl = d
		}
	}
	nextIDToken := current.IDToken
	if trimmedID := strings.TrimSpace(tokResp.IDToken); trimmedID != "" {
		verifiedUser, idErr := c.verifyIDToken(ctx, disc, trimmedID, "", false)
		if idErr != nil {
			return nil, "", idErr
		}
		if current.UserInfo.Subject != "" && verifiedUser.Subject != current.UserInfo.Subject {
			return nil, "", fmt.Errorf("refreshed id_token subject mismatch: %w", ErrIDTokenInvalid)
		}
		nextIDToken = trimmedID
	}
	next := &Session{
		ExpiresAt:    time.Now().UTC().Add(ttl),
		UserInfo:     current.UserInfo,
		AccessToken:  tokResp.AccessToken,
		RefreshToken: tokResp.RefreshToken,
		IDToken:      nextIDToken,
	}
	if next.RefreshToken == "" {
		next.RefreshToken = current.RefreshToken
	}
	sealed, err := c.sealSessionCookie(ctx, next)
	if err != nil {
		return nil, "", err
	}
	return next, sealed, nil
}

// sealSessionCookie stores full session tokens in SessionStore when configured (keeping the browser
// cookie compact at ~47 bytes to avoid RFC 6265 4 KiB silent cookie drops), or falls back to
// a stateless AES-256-GCM cookie that strips optional IDToken if the encoded payload exceeds
// maxStatelessCookieBytes.
func (c *Client) sealSessionCookie(ctx context.Context, sess *Session) (string, error) {
	sealed, err := c.codec.Seal(sess)
	if err != nil {
		return "", err
	}
	if c.cfg.SessionStore != nil {
		sid, sidErr := randomURLSafeToken(32)
		if sidErr != nil {
			return "", fmt.Errorf("generate session id: %w", sidErr)
		}
		storeTTL := c.sessionCookieTTL(sess)
		if storeErr := c.cfg.SessionStore.Set(ctx, redisSessionKeyPrefix+sid, sealed, storeTTL); storeErr != nil {
			return "", fmt.Errorf("store oidc session in session store: %w", storeErr)
		}
		return redisSessionCookiePrefix + sid, nil
	}
	if len(sealed) > maxStatelessCookieBytes && sess.IDToken != "" {
		compact := *sess
		compact.IDToken = ""
		compactSealed, cErr := c.codec.Seal(&compact)
		if cErr == nil && len(compactSealed) < len(sealed) {
			slog.Warn("oidcsso stateless session cookie exceeded 3800 bytes; stripped optional id_token (configure Config.SessionStore for server-side BFF sessions)",
				"original_bytes", len(sealed),
				"compact_bytes", len(compactSealed),
			)
			sealed = compactSealed
		}
	}
	return sealed, nil
}

func (c *Client) sessionCookieTTL(sess *Session) time.Duration {
	ttl := c.cfg.SessionTTL
	if sess != nil {
		if remaining := time.Until(sess.ExpiresAt); remaining > ttl {
			ttl = remaining
		}
	}
	if ttl <= 0 {
		ttl = defaultSessionTTL
	}
	return ttl
}

// SessionCookieExpiresAt computes the browser cookie expiration timestamp for sess.
func (c *Client) SessionCookieExpiresAt(sess *Session) time.Time {
	if sess == nil {
		return time.Now().UTC().Add(c.cfg.SessionTTL)
	}
	exp := sess.ExpiresAt
	if sess.RefreshToken != "" && c.cfg.SessionTTL > 0 {
		if sessionExp := time.Now().UTC().Add(c.cfg.SessionTTL); sessionExp.After(exp) {
			exp = sessionExp
		}
	}
	return exp
}

// UnsealSessionCookie decodes a sealed session cookie (resolving server-side reference cookies when configured).
func (c *Client) UnsealSessionCookie(ctx context.Context, rawCookie string, allowExpired bool) (*Session, error) {
	trimmed := strings.TrimSpace(rawCookie)
	if trimmed == "" {
		return nil, ErrSessionInvalid
	}
	encoded := trimmed
	if sid, isRef := strings.CutPrefix(trimmed, redisSessionCookiePrefix); isRef {
		if sid == "" || c.cfg.SessionStore == nil {
			return nil, ErrSessionInvalid
		}
		stored, err := c.cfg.SessionStore.Get(ctx, redisSessionKeyPrefix+sid)
		if err != nil || strings.TrimSpace(stored) == "" {
			return nil, ErrSessionInvalid
		}
		encoded = stored
	}
	if allowExpired {
		return c.codec.UnsealAllowExpired(encoded)
	}
	return c.codec.Unseal(encoded)
}

// DeleteSessionCookie removes a server-side session reference cookie from SessionStore if present.
func (c *Client) DeleteSessionCookie(ctx context.Context, rawCookie string) {
	if c.cfg.SessionStore == nil {
		return
	}
	sid, isRef := strings.CutPrefix(strings.TrimSpace(rawCookie), redisSessionCookiePrefix)
	if !isRef || sid == "" {
		return
	}
	if err := c.cfg.SessionStore.Del(ctx, redisSessionKeyPrefix+sid); err != nil {
		slog.Debug("oidcsso delete session failed", "error", err)
	}
}

func (c *Client) postTokenForm(ctx context.Context, endpoint string, form url.Values) (*tokenEndpointResponse, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, fmt.Errorf("build token request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("post token request: %w: %w", err, ErrTokenExchange)
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return nil, fmt.Errorf("read token response: %w: %w", err, ErrTokenExchange)
	}
	var parsed tokenEndpointResponse
	if unmarshalErr := json.Unmarshal(body, &parsed); unmarshalErr != nil && resp.StatusCode == http.StatusOK {
		return nil, fmt.Errorf("decode token response: %w: %w", unmarshalErr, ErrTokenExchange)
	}
	if resp.StatusCode != http.StatusOK || parsed.AccessToken == "" {
		if parsed.Error != "" {
			return nil, fmt.Errorf("%s (%s): %w", parsed.Error, parsed.ErrorDescription, ErrTokenExchange)
		}
		return nil, fmt.Errorf("token endpoint HTTP %d: %w", resp.StatusCode, ErrTokenExchange)
	}
	return &parsed, nil
}

type idTokenClaims struct {
	jwt.RegisteredClaims
	Nonce    string   `json:"nonce"`
	Email    string   `json:"email"`
	Name     string   `json:"name"`
	Username string   `json:"preferred_username"`
	Role     string   `json:"role"`
	OrgID    string   `json:"org_id"`
	Roles    []string `json:"roles"`
	Groups   []string `json:"groups"`
}

func (c *Client) getOrCreateJWKS(jwksURI string) *authmw.JWKSCache {
	c.jwksMu.Lock()
	defer c.jwksMu.Unlock()
	if c.jwks == nil || (c.ownsJWKS && jwksURI != "" && c.jwksURI != jwksURI) {
		c.jwks = authmw.NewJWKSCache(jwksURI, authmw.WithHTTPClient(c.httpClient))
		c.jwksURI = jwksURI
		c.ownsJWKS = true
	}
	return c.jwks
}

func (c *Client) verifyIDToken(ctx context.Context, disc *DiscoveryMetadata, rawIDToken, expectedNonce string, checkNonce bool) (*UserInfo, error) {
	jwks := c.getOrCreateJWKS(disc.JWKSURI)
	claims := &idTokenClaims{}
	tok, err := jwt.ParseWithClaims(rawIDToken, claims, func(t *jwt.Token) (any, error) {
		if _, ok := t.Method.(*jwt.SigningMethodRSA); !ok {
			return nil, fmt.Errorf("unexpected id_token signing method: %w", ErrIDTokenInvalid)
		}
		kid, ok := t.Header["kid"].(string)
		if !ok {
			kid = ""
		}
		return jwks.GetKey(ctx, kid)
	},
		jwt.WithValidMethods([]string{"RS256", "RS384", "RS512"}),
		jwt.WithIssuer(c.cfg.IssuerURL),
		jwt.WithAudience(c.cfg.ClientID),
		jwt.WithExpirationRequired(),
	)
	if err != nil || !tok.Valid {
		return nil, fmt.Errorf("verify id_token signature/claims: %w: %w", err, ErrIDTokenInvalid)
	}
	if checkNonce && (expectedNonce == "" || subtle.ConstantTimeCompare([]byte(claims.Nonce), []byte(expectedNonce)) != 1) {
		return nil, fmt.Errorf("id_token nonce mismatch: %w", ErrIDTokenInvalid)
	}
	return &UserInfo{
		Subject:  claims.Subject,
		Username: claims.Username,
		Email:    claims.Email,
		Name:     claims.Name,
		Role:     claims.Role,
		OrgID:    claims.OrgID,
		Roles:    claims.Roles,
		Groups:   claims.Groups,
	}, nil
}

func (c *Client) fetchUserInfo(ctx context.Context, endpoint, accessToken string) (*UserInfo, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, http.NoBody)
	if err != nil {
		return nil, fmt.Errorf("build userinfo request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch userinfo: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("userinfo HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return nil, fmt.Errorf("read userinfo: %w", err)
	}
	var ui UserInfo
	if err := json.Unmarshal(body, &ui); err != nil {
		return nil, fmt.Errorf("decode userinfo: %w", err)
	}
	return &ui, nil
}

func mergeUserInfo(dst, src *UserInfo) {
	if dst.Subject == "" {
		dst.Subject = src.Subject
	}
	if dst.Username == "" {
		dst.Username = src.Username
	}
	if dst.Email == "" {
		dst.Email = src.Email
	}
	if dst.Name == "" {
		dst.Name = src.Name
	}
	if dst.Role == "" {
		dst.Role = src.Role
	}
	if dst.OrgID == "" {
		dst.OrgID = src.OrgID
	}
	if len(dst.Roles) == 0 && len(src.Roles) > 0 {
		dst.Roles = src.Roles
	}
	if len(dst.Groups) == 0 && len(src.Groups) > 0 {
		dst.Groups = src.Groups
	}
}

// EndSessionURL builds the Passport logout URL with optional id_token_hint and sanitized post_logout_redirect_uri.
func (c *Client) EndSessionURL(ctx context.Context, idTokenHint, postLogoutURL string) string {
	target := sanitizeLogoutTarget(postLogoutURL, c.cfg.PostLogoutURL, c.cfg.RedirectURL)
	baseURL := c.cfg.IssuerURL + "/oauth/logout"
	if disc, err := c.Discovery(ctx); err == nil && disc != nil && disc.EndSessionEndpoint != "" {
		baseURL = disc.EndSessionEndpoint
	}
	u, err := url.Parse(baseURL)
	if err != nil {
		return baseURL
	}
	q := u.Query()
	if idTokenHint != "" {
		q.Set("id_token_hint", idTokenHint)
	}
	if target != "" {
		q.Set("post_logout_redirect_uri", target)
	}
	u.RawQuery = q.Encode()
	return u.String()
}

func sanitizeLogoutTarget(target, fallback, redirectURL string) string {
	safeFallback := sanitizeConfiguredTarget(fallback, redirectURL)
	t := strings.TrimSpace(target)
	if t == "" {
		return safeFallback
	}
	if strings.HasPrefix(t, "/") && !strings.HasPrefix(t, "//") && !strings.HasPrefix(t, "/\\") {
		return t
	}
	if isSameOriginHTTPURL(t, redirectURL) {
		return t
	}
	return safeFallback
}

func sanitizeConfiguredTarget(fallback, redirectURL string) string {
	f := strings.TrimSpace(fallback)
	if f == "" {
		return "/"
	}
	if strings.HasPrefix(f, "/") && !strings.HasPrefix(f, "//") && !strings.HasPrefix(f, "/\\") {
		return f
	}
	if isSameOriginHTTPURL(f, redirectURL) {
		return f
	}
	return "/"
}

func isSameOriginHTTPURL(rawTarget, rawBase string) bool {
	tu, tErr := url.Parse(rawTarget)
	bu, bErr := url.Parse(rawBase)
	if tErr != nil || bErr != nil || !tu.IsAbs() || !bu.IsAbs() {
		return false
	}
	ts := strings.ToLower(tu.Scheme)
	bs := strings.ToLower(bu.Scheme)
	if (ts != "https" && ts != "http") || ts != bs {
		return false
	}
	return strings.EqualFold(tu.Host, bu.Host) && tu.Host != ""
}

func randomURLSafeToken(byteLen int) (string, error) {
	b := make([]byte, byteLen)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("read random bytes: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
