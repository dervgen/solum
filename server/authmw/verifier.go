// Package authmw provides pure net/http JWT/JWKS authentication middleware
// supporting RS256 OIDC JWKS, optional HMAC, User & M2M App principals,
// anti-spoofing multi-tenant org resolution (OrgID/OrgSlug), and token
// revocation hooks.
package authmw

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	solumerrors "github.com/dervgen/solum/core/errors"
	"github.com/golang-jwt/jwt/v5"
)

// Principal types carried in access tokens.
const (
	PrincipalTypeUser    = "user"
	PrincipalTypeApp     = "app"
	PrincipalTypeIDToken = "id_token"
	detailKeyReason      = "reason"
)

// ErrOrgAccessDenied indicates the requested X-Org-ID is not among the
// caller's verified organization memberships.
var ErrOrgAccessDenied = errors.New("organization access denied")

// RevocationChecker checks whether a structurally valid token has been revoked.
type RevocationChecker interface {
	IsRevoked(ctx context.Context, tokenSHA256, subject string, issuedAt time.Time) (bool, error)
}

// RevocationCheckFunc adapts a function to RevocationChecker.
type RevocationCheckFunc func(ctx context.Context, tokenSHA256, subject string, issuedAt time.Time) (bool, error)

// IsRevoked calls f.
func (f RevocationCheckFunc) IsRevoked(ctx context.Context, tokenSHA256, subject string, issuedAt time.Time) (bool, error) {
	return f(ctx, tokenSHA256, subject, issuedAt)
}

// Config configures JWT/JWKS authentication.
type Config struct {
	Revocation RevocationChecker
	JWKS       *JWKSCache
	JWKSURL    string
	Issuer     string
	Audience   string
	JWTSecret  []byte
	SkipPaths  []string
	// DisableHMACWhenJWKS explicitly forces HMAC fallback off when JWKS is configured,
	// overriding AllowHMACWhenJWKS if both are set (HMAC fallback is already off by default).
	// Sunset window: scheduled for removal in solum/server@v0.4.0.
	DisableHMACWhenJWKS bool
	// AllowHMACWhenJWKS explicitly opts in to HMAC fallback when JWKS is also configured (default: false, fail-closed).
	AllowHMACWhenJWKS    bool
	RequireAudience      bool
	AllowMissingAudience bool
}

// Claims represents normalized JWT claims extracted from a validated user or M2M app access token.
type Claims struct {
	jwt.RegisteredClaims

	Subject    string   `json:"sub"`
	Type       string   `json:"type,omitempty"`
	UserID     string   `json:"user_id,omitempty"`
	AppID      string   `json:"app_id,omitempty"`
	MachineID  string   `json:"machine_id,omitempty"`
	NodeName   string   `json:"node_name,omitempty"`
	AgentType  string   `json:"agent_type,omitempty"`
	Email      string   `json:"email,omitempty"`
	Username   string   `json:"username,omitempty"`
	Role       string   `json:"role,omitempty"`
	TrustLevel string   `json:"trust_level,omitempty"`
	OrgID      string   `json:"org_id,omitempty"`
	OrgSlug    string   `json:"org_slug,omitempty"`
	Roles      []string `json:"roles,omitempty"`
	Scopes     []string `json:"scopes,omitempty"`
	Scope      string   `json:"scope,omitempty"`
	Orgs       []string `json:"orgs,omitempty"`
	OrgSlugs   []string `json:"org_slugs,omitempty"`
}

// Normalize reconciles singular/plural fields after JSON unmarshaling.
func (c *Claims) Normalize() {
	if c.Subject == "" && c.RegisteredClaims.Subject != "" {
		c.Subject = c.RegisteredClaims.Subject
	}
	if c.Scope != "" {
		for _, field := range strings.Fields(c.Scope) {
			if !slices.Contains(c.Scopes, field) {
				c.Scopes = append(c.Scopes, field)
			}
		}
	}
	if c.Role != "" && !slices.Contains(c.Roles, c.Role) {
		c.Roles = append([]string{c.Role}, c.Roles...)
	}
	if c.Role == "" && len(c.Roles) > 0 {
		c.Role = c.Roles[0]
	}
	if c.Type == "" {
		if c.AppID != "" && c.UserID == "" {
			c.Type = PrincipalTypeApp
		} else {
			c.Type = PrincipalTypeUser
		}
	}
	if c.Type == PrincipalTypeUser && c.UserID == "" {
		c.UserID = c.Subject
	}
	if c.OrgID != "" && !slices.Contains(c.Orgs, c.OrgID) {
		c.Orgs = append([]string{c.OrgID}, c.Orgs...)
	}
	if c.OrgSlug != "" && !slices.Contains(c.OrgSlugs, c.OrgSlug) {
		c.OrgSlugs = append([]string{c.OrgSlug}, c.OrgSlugs...)
	}
}

// HasRole reports whether the principal holds targetRole.
func (c *Claims) HasRole(targetRole string) bool {
	if c == nil || targetRole == "" {
		return false
	}
	if strings.EqualFold(c.Role, targetRole) {
		return true
	}
	for _, r := range c.Roles {
		if strings.EqualFold(r, targetRole) {
			return true
		}
	}
	return false
}

// HasScope reports whether Scopes includes requiredScope or wildcard "*".
func (c *Claims) HasScope(requiredScope string) bool {
	if c == nil {
		return false
	}
	for _, s := range c.Scopes {
		if s == "*" || s == requiredScope {
			return true
		}
	}
	return false
}

// ResolveOrgID resolves the active organization ID without trusting an
// unverified client X-Org-ID header.
func (c *Claims) ResolveOrgID(requestedOrgHeader string) (string, error) {
	if c == nil {
		return "", ErrOrgAccessDenied
	}
	headerOrg := strings.TrimSpace(requestedOrgHeader)
	if headerOrg == "" {
		return c.OrgID, nil
	}
	if c.OrgID == headerOrg || slices.Contains(c.Orgs, headerOrg) {
		return headerOrg, nil
	}
	return "", ErrOrgAccessDenied
}

// VerifyAudience reports whether claims satisfies expected audience.
func VerifyAudience(claims *Claims, expected string, required bool) bool {
	expected = strings.TrimSpace(expected)
	if expected == "" {
		return !required
	}
	if claims == nil {
		return false
	}
	auds, err := claims.GetAudience()
	if err != nil || len(auds) == 0 {
		return !required
	}
	return slices.Contains(auds, expected)
}

type claimsKey struct{}

// WithClaims attaches verified claims to ctx.
func WithClaims(ctx context.Context, claims *Claims) context.Context {
	return context.WithValue(ctx, claimsKey{}, claims)
}

// ClaimsFromContext retrieves verified JWT Claims from ctx.
func ClaimsFromContext(ctx context.Context) (*Claims, bool) {
	if ctx == nil {
		return nil, false
	}
	c, ok := ctx.Value(claimsKey{}).(*Claims)
	return c, ok && c != nil
}

// Authenticator validates Bearer JWT tokens using JWKS and/or HMAC.
type Authenticator struct {
	jwks            *JWKSCache
	parser          *jwt.Parser
	skipSet         map[string]bool
	validMethods    []string
	cfg             Config
	allowHMAC       bool
	requireAudience bool
	ownsJWKS        bool
}

// NewAuthenticator constructs a standalone JWT/JWKS Authenticator.
// Call Close on shutdown when JWKSURL was provided without a caller-managed JWKS cache.
func NewAuthenticator(cfg Config) *Authenticator {
	skipSet := make(map[string]bool, len(cfg.SkipPaths))
	for _, p := range cfg.SkipPaths {
		skipSet[p] = true
	}

	ownsJWKS := cfg.JWKS == nil && cfg.JWKSURL != ""
	jwks := cfg.JWKS
	if ownsJWKS {
		jwks = NewJWKSCache(cfg.JWKSURL)
	}

	hmacAllowedWithJWKS := cfg.AllowHMACWhenJWKS && !cfg.DisableHMACWhenJWKS
	allowHMAC := len(cfg.JWTSecret) > 0 && (jwks == nil || hmacAllowedWithJWKS)
	var validMethods []string
	if allowHMAC {
		validMethods = append(validMethods, "HS256", "HS384", "HS512")
	}
	if jwks != nil {
		validMethods = append(validMethods, "RS256", "RS384", "RS512")
	}

	parserOpts := make([]jwt.ParserOption, 0, 3)
	parserOpts = append(parserOpts,
		jwt.WithValidMethods(validMethods),
		jwt.WithExpirationRequired(),
	)
	if cfg.Issuer != "" {
		parserOpts = append(parserOpts, jwt.WithIssuer(cfg.Issuer))
	}

	requireAudience := cfg.RequireAudience || (strings.TrimSpace(cfg.Audience) != "" && !cfg.AllowMissingAudience)

	return &Authenticator{
		cfg:             cfg,
		jwks:            jwks,
		parser:          jwt.NewParser(parserOpts...),
		skipSet:         skipSet,
		validMethods:    validMethods,
		allowHMAC:       allowHMAC,
		requireAudience: requireAudience,
		ownsJWKS:        ownsJWKS,
	}
}

// Close stops any internally created JWKS background refresh goroutine.
func (a *Authenticator) Close() {
	if a != nil && a.ownsJWKS && a.jwks != nil {
		if err := a.jwks.Close(); err != nil {
			slog.Warn("authmw jwks close error", "error", err)
		}
	}
}

// ShouldSkipPath reports whether urlPath is listed in Config.SkipPaths.
func (a *Authenticator) ShouldSkipPath(urlPath string) bool {
	return a != nil && a.skipSet[urlPath]
}

// VerifyToken validates a raw JWT string (without "Bearer " prefix) and returns
// normalized claims and verification scheme ("rs256" or "hmac").
func (a *Authenticator) VerifyToken(ctx context.Context, tokenStr string) (*Claims, string, error) {
	if a == nil {
		return nil, "", errors.New("authenticator not initialized")
	}
	tokenStr = strings.TrimSpace(tokenStr)
	if tokenStr == "" {
		return nil, "", errors.New("missing authorization token")
	}
	if len(a.validMethods) == 0 {
		return nil, "", errors.New("authentication verifier not configured")
	}

	claims := &Claims{}
	var scheme string
	token, err := a.parser.ParseWithClaims(tokenStr, claims, func(t *jwt.Token) (any, error) {
		if typ, ok := t.Header["typ"].(string); ok && strings.EqualFold(typ, "id+jwt") {
			return nil, fmt.Errorf("id_token cannot be used as access token")
		}
		switch t.Method.(type) {
		case *jwt.SigningMethodRSA:
			if a.jwks == nil {
				return nil, jwt.ErrSignatureInvalid
			}
			kid, ok := t.Header["kid"].(string)
			if !ok {
				kid = ""
			}
			scheme = "rs256"
			return a.jwks.GetKey(ctx, kid)
		case *jwt.SigningMethodHMAC:
			if !a.allowHMAC || len(a.cfg.JWTSecret) == 0 {
				return nil, jwt.ErrSignatureInvalid
			}
			scheme = "hmac"
			return a.cfg.JWTSecret, nil
		default:
			return nil, jwt.ErrSignatureInvalid
		}
	})
	if err != nil || !token.Valid {
		return nil, "", errors.New("invalid or expired token")
	}
	if strings.EqualFold(claims.Type, PrincipalTypeIDToken) {
		return nil, "", errors.New("id_token is not a valid access token")
	}
	claims.Normalize()
	if claims.Subject == "" {
		return nil, "", errors.New("token missing subject claim")
	}
	if a.cfg.Audience != "" {
		if !VerifyAudience(claims, a.cfg.Audience, a.requireAudience) {
			auds, audErr := claims.GetAudience()
			if audErr != nil || len(auds) == 0 {
				return nil, "", errors.New("missing required token audience")
			}
			return nil, "", errors.New("invalid token audience")
		}
	}
	if a.cfg.Revocation != nil {
		const errMsgTokenRevoked = "token has been revoked"
		sum := sha256.Sum256([]byte(tokenStr))
		tokenHash := hex.EncodeToString(sum[:])
		var issuedAt time.Time
		if claims.IssuedAt != nil {
			issuedAt = claims.IssuedAt.Time
		}
		checkSubject := func(hash, subject, field string) bool {
			revoked, revErr := a.cfg.Revocation.IsRevoked(ctx, hash, subject, issuedAt)
			if revErr != nil {
				slog.WarnContext(ctx, "authmw: revocation check failed; failing closed",
					field, subject,
					"error", revErr,
				)
				return true
			}
			return revoked
		}
		if checkSubject(tokenHash, claims.Subject, "subject") {
			return nil, "", errors.New(errMsgTokenRevoked)
		}
		if claims.AppID != "" && claims.AppID != claims.Subject {
			if checkSubject("", claims.AppID, "app_id") {
				return nil, "", errors.New(errMsgTokenRevoked)
			}
		}
		if claims.MachineID != "" && claims.MachineID != claims.Subject && claims.MachineID != claims.AppID {
			if checkSubject("", claims.MachineID, "machine_id") {
				return nil, "", errors.New(errMsgTokenRevoked)
			}
		}
	}
	return claims, scheme, nil
}

// ExtractBearerToken parses an Authorization: Bearer <token> header value.
func ExtractBearerToken(authHeader string) (string, error) {
	if authHeader == "" {
		return "", errors.New("missing authorization header")
	}
	parts := strings.SplitN(authHeader, " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "bearer") || strings.TrimSpace(parts[1]) == "" {
		return "", errors.New("invalid authorization header format")
	}
	return strings.TrimSpace(parts[1]), nil
}

// AuthenticateRequest extracts and validates an Authorization: Bearer token from r.
func (a *Authenticator) AuthenticateRequest(r *http.Request) (*Claims, string, context.Context, error) {
	if r == nil {
		return nil, "", context.Background(), errors.New("request is required")
	}
	tokenStr, err := ExtractBearerToken(r.Header.Get("Authorization"))
	if err != nil {
		return nil, "", r.Context(), err
	}
	claims, scheme, err := a.VerifyToken(r.Context(), tokenStr)
	if err != nil {
		return nil, "", r.Context(), err
	}
	return claims, scheme, WithClaims(r.Context(), claims), nil
}

// MiddlewareHTTP wraps next with Bearer JWT/JWKS authentication using standard net/http.
func (a *Authenticator) MiddlewareHTTP(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if a != nil && r.URL != nil && a.ShouldSkipPath(r.URL.Path) {
			if next != nil {
				next.ServeHTTP(w, r)
			}
			return
		}
		_, _, ctx, err := a.AuthenticateRequest(r)
		if err != nil {
			solumerrors.WriteCodeHTTP(w, http.StatusUnauthorized, solumerrors.ECUnauthorized, err.Error(), nil, "")
			return
		}
		if next != nil {
			next.ServeHTTP(w, r.WithContext(ctx))
		}
	})
}

// RequireScopeHTTP wraps next and enforces that verified claims include requiredScope or "*".
func RequireScopeHTTP(requiredScope string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claims, ok := ClaimsFromContext(r.Context())
		if !ok {
			solumerrors.WriteCodeHTTP(w, http.StatusForbidden, solumerrors.ECForbidden, "no claims in context",
				map[string]any{"required": requiredScope}, "")
			return
		}
		if !claims.HasScope(requiredScope) {
			solumerrors.WriteCodeHTTP(w, http.StatusForbidden, solumerrors.ECForbidden, "token does not have the required scope",
				map[string]any{"required": requiredScope, "granted": claims.Scopes}, "")
			return
		}
		if next != nil {
			next.ServeHTTP(w, r)
		}
	})
}

// InternalServiceConfig configures zero-trust east-west service authentication.
type InternalServiceConfig struct {
	AllowedCallers      []string
	RequiredScope       string
	Base                Config
	RequireAppPrincipal bool
}

// InternalServiceHTTP enforces M2M east-west authentication on a standard net/http handler.
func InternalServiceHTTP(cfg InternalServiceConfig, next http.Handler) (http.Handler, func()) {
	baseCfg := cfg.Base
	baseCfg.Audience = strings.TrimSpace(baseCfg.Audience)
	baseCfg.RequireAudience = true
	baseCfg.AllowMissingAudience = false

	if baseCfg.Audience == "" {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			solumerrors.WriteCodeHTTP(w, http.StatusUnauthorized, solumerrors.ECUnauthorized, "internal service audience verifier not configured", nil, "")
		}), func() {}
	}

	auth := NewAuthenticator(baseCfg)
	allowedSet := make(map[string]bool, len(cfg.AllowedCallers))
	for _, caller := range cfg.AllowedCallers {
		if trimmed := strings.TrimSpace(caller); trimmed != "" {
			allowedSet[trimmed] = true
		}
	}
	requiredScope := strings.TrimSpace(cfg.RequiredScope)

	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claims, _, ctx, err := auth.AuthenticateRequest(r)
		if err != nil {
			solumerrors.WriteCodeHTTP(w, http.StatusUnauthorized, solumerrors.ECUnauthorized, err.Error(), nil, "")
			return
		}
		if cfg.RequireAppPrincipal && !strings.EqualFold(claims.Type, PrincipalTypeApp) {
			solumerrors.WriteCodeHTTP(w, http.StatusForbidden, solumerrors.ECForbidden,
				"endpoint requires machine-to-machine application token",
				map[string]string{detailKeyReason: "app_principal_required"}, "")
			return
		}
		if len(allowedSet) > 0 && !allowedSet[claims.Subject] && !allowedSet[claims.AppID] {
			solumerrors.WriteCodeHTTP(w, http.StatusForbidden, solumerrors.ECForbidden,
				"caller identity is not in internal service allowlist",
				map[string]string{detailKeyReason: "caller_not_allowed"}, "")
			return
		}
		if requiredScope != "" && !claims.HasScope(requiredScope) {
			solumerrors.WriteCodeHTTP(w, http.StatusForbidden, solumerrors.ECForbidden,
				"token does not have the required internal service scope",
				map[string]string{detailKeyReason: "scope_denied"}, "")
			return
		}
		if next != nil {
			next.ServeHTTP(w, r.WithContext(ctx))
		}
	})
	return h, auth.Close
}
