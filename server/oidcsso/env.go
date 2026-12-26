package oidcsso

import (
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"

	"github.com/dervgen/solum/server/authmw"
)

// EnvConfig specifies service-level defaults for NewClientFromEnv.
type EnvConfig struct {
	StateStore          StateStore
	SessionStore        SessionKVStore
	JWKS                *authmw.JWKSCache
	HTTPClient          *http.Client
	EnvPrefix           string
	PassportURL         string
	IssuerURL           string
	ClientID            string
	DefaultRedirectURL  string
	DefaultCookieName   string
	SessionCookieDomain string
	DefaultScopes       []string
}

// CookieName returns the configured HTTP cookie name used for sealed sessions.
func (c *Client) CookieName() string {
	return c.cfg.CookieName
}

// CookieDomain returns the configured cookie domain.
func (c *Client) CookieDomain() string {
	return c.cfg.CookieDomain
}

// CookieSecure reports whether session cookies set the Secure attribute.
func (c *Client) CookieSecure() bool {
	return c.cookieSecure
}

// RedirectURL returns the configured OAuth callback redirect URL.
func (c *Client) RedirectURL() string {
	return c.cfg.RedirectURL
}

// IsSameOriginHTTPURL reports whether rawTarget shares scheme, host, and port with rawBase.
func IsSameOriginHTTPURL(rawTarget, rawBase string) bool {
	return isSameOriginHTTPURL(rawTarget, rawBase)
}

// NewClientFromEnv initializes an optional OIDC BFF Client from environment
// variables using "<EnvPrefix>_OIDC_*" with fallback to "PASSPORT_OIDC_*".
// Returns (nil, nil) when no OIDC client ID is configured.
func NewClientFromEnv(cfg EnvConfig) (*Client, error) {
	prefix := strings.ToUpper(strings.TrimSpace(cfg.EnvPrefix))
	envGet := func(suffix string) string {
		if prefix != "" {
			if v := strings.TrimSpace(os.Getenv(prefix + "_OIDC_" + suffix)); v != "" {
				return v
			}
		}
		return strings.TrimSpace(os.Getenv("PASSPORT_OIDC_" + suffix))
	}

	clientID := strings.TrimSpace(cfg.ClientID)
	if clientID == "" {
		clientID = envGet("CLIENT_ID")
	}
	if clientID == "" {
		return nil, nil
	}

	serverMode := strings.ToLower(strings.TrimSpace(firstNonEmptyEnv(
		prefixedEnv(prefix, "_ENV"),
		os.Getenv("SERVER_MODE"),
	)))
	isRelease := serverMode == "release" || serverMode == "production" || serverMode == "prod"

	redirectURL := firstNonEmptyEnv(envGet("REDIRECT_URL"), cfg.DefaultRedirectURL)
	if redirectURL == "" {
		return nil, fmt.Errorf("oidc redirect_url is required when client_id is set: %w", ErrInvalidConfig)
	}
	parsedRedirect, err := url.Parse(redirectURL)
	if err != nil {
		return nil, fmt.Errorf("oidc redirect_url: %w", ErrInvalidConfig)
	}
	if isRelease && !strings.EqualFold(parsedRedirect.Scheme, "https") {
		return nil, fmt.Errorf("release mode requires https redirect_url (got %q): %w", redirectURL, ErrInvalidConfig)
	}

	cookieSecureRaw := strings.ToLower(envGet("COOKIE_SECURE"))
	cookieSecure := strings.EqualFold(parsedRedirect.Scheme, "https")
	switch cookieSecureRaw {
	case "true", "1":
		cookieSecure = true
	case "false", "0":
		if isRelease {
			return nil, fmt.Errorf("release mode forbids insecure OIDC session cookies: %w", ErrInvalidConfig)
		}
		cookieSecure = false
	}

	isExplicitDev := serverMode == "dev" || serverMode == "development" || serverMode == "local" || serverMode == "test"
	sessionKey := firstNonEmptyEnv(envGet("SESSION_KEY"), os.Getenv("PASSPORT_SESSION_KEY_HEX"))
	allowEphemeral := isExplicitDev && strings.EqualFold(envGet("ALLOW_EPHEMERAL_KEY"), "true")

	passportURL := strings.TrimRight(firstNonEmptyEnv(cfg.PassportURL, os.Getenv("PASSPORT_URL")), "/")
	issuerURL := firstNonEmptyEnv(cfg.IssuerURL, envGet("ISSUER_URL"), os.Getenv("PASSPORT_ISSUER"), passportURL)
	cookieName := firstNonEmptyEnv(envGet("COOKIE_NAME"), cfg.DefaultCookieName)
	cookieDomain := firstNonEmptyEnv(envGet("COOKIE_DOMAIN"), cfg.SessionCookieDomain)

	scopes := cfg.DefaultScopes
	if len(scopes) == 0 {
		scopes = []string{"openid", "profile", "email", "groups", "offline_access"}
	}

	return NewClient(Config{
		HTTPClient:        cfg.HTTPClient,
		StateStore:        cfg.StateStore,
		SessionStore:      cfg.SessionStore,
		JWKS:              cfg.JWKS,
		IssuerURL:         issuerURL,
		ClientID:          clientID,
		ClientSecret:      envGet("CLIENT_SECRET"),
		RedirectURL:       redirectURL,
		PostLoginURL:      firstNonEmptyEnv(envGet("POST_LOGIN_URL"), "/"),
		PostLogoutURL:     firstNonEmptyEnv(envGet("POST_LOGOUT_URL"), "/"),
		CookieName:        cookieName,
		CookieDomain:      cookieDomain,
		CookieSecure:      cookieSecure,
		SessionKeyHex:     sessionKey,
		AllowEphemeralKey: allowEphemeral,
		Scopes:            scopes,
	})
}

func prefixedEnv(prefix, suffix string) string {
	if prefix == "" {
		return ""
	}
	return strings.TrimSpace(os.Getenv(prefix + suffix))
}

func firstNonEmptyEnv(values ...string) string {
	for _, v := range values {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			return trimmed
		}
	}
	return ""
}
