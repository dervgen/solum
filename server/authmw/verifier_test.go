package authmw

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestAuthenticatorHTTPAndOrgSlug(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	auth := NewAuthenticator(Config{
		JWTSecret: secret,
		Issuer:    "https://issuer.example",
		Audience:  "service-a",
		SkipPaths: []string{"/healthz"},
	})
	defer auth.Close()

	tok := jwt.NewWithClaims(jwt.SigningMethodHS256, &Claims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    "https://issuer.example",
			Audience:  jwt.ClaimStrings{"service-a"},
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
		},
		Subject: "usr_1",
		OrgID:   "org_uuid_1",
		OrgSlug: "acme",
		Scopes:  []string{"read"},
	})
	signed, err := tok.SignedString(secret)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}

	var gotClaims *Claims
	protected := auth.MiddlewareHTTP(RequireScopeHTTP("read", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotClaims, _ = ClaimsFromContext(r.Context())
		w.WriteHeader(http.StatusOK)
	})))

	req := httptest.NewRequest(http.MethodGet, "/api/items", http.NoBody)
	req.Header.Set("Authorization", "Bearer "+signed)
	rec := httptest.NewRecorder()
	protected.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (%s)", rec.Code, rec.Body.String())
	}
	if gotClaims == nil || gotClaims.OrgSlug != "acme" || len(gotClaims.OrgSlugs) != 1 {
		t.Fatalf("expected OrgSlug/OrgSlugs preserved: %+v", gotClaims)
	}
	if _, err := gotClaims.ResolveOrgID("other-org"); err == nil {
		t.Fatalf("expected spoofed org id to be rejected")
	}

	// Skip path bypasses auth
	recSkip := httptest.NewRecorder()
	auth.MiddlewareHTTP(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})).ServeHTTP(recSkip, httptest.NewRequest(http.MethodGet, "/healthz", http.NoBody))
	if recSkip.Code != http.StatusOK {
		t.Fatalf("expected skip path 200, got %d", recSkip.Code)
	}
}

func TestAuthenticator_HMACFailClosedWhenJWKSConfigured(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	tok := jwt.NewWithClaims(jwt.SigningMethodHS256, &Claims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    "https://issuer.example",
			Audience:  jwt.ClaimStrings{"service-a"},
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
		},
		Subject: "usr_1",
	})
	signed, err := tok.SignedString(secret)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}

	jwks := NewJWKSCache("http://127.0.0.1:1/unused")
	defer func() { _ = jwks.Close() }()

	// Default fail-closed: HMAC rejected when JWKS is configured.
	defaultAuth := NewAuthenticator(Config{
		JWKS:      jwks,
		JWTSecret: secret,
		Issuer:    "https://issuer.example",
		Audience:  "service-a",
	})
	defer defaultAuth.Close()
	if _, _, err := defaultAuth.VerifyToken(t.Context(), signed); err == nil {
		t.Fatalf("expected HS256 token to be rejected by default when JWKS is configured")
	}

	// Explicit opt-in via AllowHMACWhenJWKS=true permits HS256 alongside JWKS.
	optInAuth := NewAuthenticator(Config{
		JWKS:              jwks,
		JWTSecret:         secret,
		Issuer:            "https://issuer.example",
		Audience:          "service-a",
		AllowHMACWhenJWKS: true,
	})
	defer optInAuth.Close()
	claims, _, err := optInAuth.VerifyToken(t.Context(), signed)
	if err != nil {
		t.Fatalf("expected HS256 token to succeed when AllowHMACWhenJWKS=true, got: %v", err)
	}
	if claims == nil || claims.Subject != "usr_1" {
		t.Fatalf("unexpected claims under AllowHMACWhenJWKS=true: %+v", claims)
	}
}
