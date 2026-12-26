// Package jwt provides an ephemeral OIDC/JWKS test authority for minting
// RS256/HS256/negative-case JWTs and testing live JWKS key rotation.
package jwt

import (
	"crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	algRS256 = "RS256"
	algHS256 = "HS256"
	algNone  = "none"
	jwtTyp   = "JWT"
	hdrAlg   = "alg"
	hdrTyp   = "typ"
)

// RSAJWK represents an RFC 7517 RSA public JSON Web Key.
type RSAJWK struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Alg string `json:"alg"`
	Use string `json:"use"`
	N   string `json:"n"`
	E   string `json:"e"`
}

// TokenOptions customizes claims minted by FakeOIDC.
type TokenOptions struct {
	Extra     map[string]any
	IssuedAt  time.Time
	Subject   string
	Audience  string
	Issuer    string
	TokenType string
	Kid       string
	Scopes    []string
	ExpiresIn time.Duration
}

// FakeOIDC is an in-process httptest OIDC discovery & JWKS server supporting
// runtime key rotation and JWKS fetch counting.
type FakeOIDC struct {
	server    *httptest.Server
	keys      map[string]*rsa.PrivateKey
	activeKid string
	keyOrder  []string
	jwksCount atomic.Int64
	mu        sync.RWMutex
}

// NewFakeOIDC starts an ephemeral OIDC/JWKS server registered for automatic
// shutdown via tb.Cleanup.
func NewFakeOIDC(tb testing.TB) *FakeOIDC {
	tb.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		tb.Fatalf("jwt.NewFakeOIDC: generate rsa key: %v", err)
	}
	const initialKid = "testkit-key-1"
	oidc := &FakeOIDC{
		keys:      map[string]*rsa.PrivateKey{initialKid: priv},
		keyOrder:  []string{initialKid},
		activeKid: initialKid,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", oidc.handleDiscovery)
	mux.HandleFunc("GET /.well-known/jwks.json", oidc.handleJWKS)
	oidc.server = httptest.NewServer(mux)
	tb.Cleanup(oidc.Close)
	return oidc
}

// Close shuts down the underlying httptest server.
func (f *FakeOIDC) Close() {
	if f != nil && f.server != nil {
		f.server.Close()
	}
}

// Issuer returns the base URL of the fake OIDC server (usable as JWT iss).
func (f *FakeOIDC) Issuer() string {
	return f.server.URL
}

// JWKSURL returns the full /.well-known/jwks.json endpoint URL.
func (f *FakeOIDC) JWKSURL() string {
	return f.server.URL + "/.well-known/jwks.json"
}

// ActiveKid returns the key ID currently used to sign newly minted RS256 tokens.
func (f *FakeOIDC) ActiveKid() string {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.activeKid
}

// JWKSFetchCount returns the number of HTTP GET requests served by /.well-known/jwks.json.
func (f *FakeOIDC) JWKSFetchCount() int64 {
	return f.jwksCount.Load()
}

// RotateKey generates a fresh RSA-2048 keypair under newKid and promotes it to active.
// If keepPrevious is true, existing keys remain published in JWKS for zero-downtime rotation.
func (f *FakeOIDC) RotateKey(tb testing.TB, newKid string, keepPrevious bool) {
	tb.Helper()
	if newKid == "" {
		tb.Fatalf("jwt.RotateKey: newKid must not be empty")
	}
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		tb.Fatalf("jwt.RotateKey: generate rsa key: %v", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if !keepPrevious {
		f.keys = make(map[string]*rsa.PrivateKey, 1)
		f.keyOrder = nil
	}
	if _, exists := f.keys[newKid]; !exists {
		f.keyOrder = append(f.keyOrder, newKid)
	}
	f.keys[newKid] = priv
	f.activeKid = newKid
}

// MintRS256 signs a valid RS256 JWT using the active (or specified) RSA key.
func (f *FakeOIDC) MintRS256(tb testing.TB, opts TokenOptions) string {
	tb.Helper()
	f.mu.RLock()
	kid := opts.Kid
	if kid == "" {
		kid = f.activeKid
	}
	priv := f.keys[kid]
	f.mu.RUnlock()
	if priv == nil {
		tb.Fatalf("jwt.MintRS256: unknown kid %q", kid)
	}
	claims := f.buildClaims(opts)
	tok, err := SignRS256(priv, kid, claims)
	if err != nil {
		tb.Fatalf("jwt.MintRS256: %v", err)
	}
	return tok
}

// MintExpired signs an RS256 JWT that expired one hour ago.
func (f *FakeOIDC) MintExpired(tb testing.TB, opts TokenOptions) string {
	tb.Helper()
	opts.IssuedAt = time.Now().Add(-2 * time.Hour)
	opts.ExpiresIn = time.Hour
	return f.MintRS256(tb, opts)
}

// MintUnknownKid signs an RS256 JWT carrying a kid not published in JWKS.
func (f *FakeOIDC) MintUnknownKid(tb testing.TB, unknownKid string, opts TokenOptions) string {
	tb.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		tb.Fatalf("jwt.MintUnknownKid: generate key: %v", err)
	}
	claims := f.buildClaims(opts)
	tok, err := SignRS256(priv, unknownKid, claims)
	if err != nil {
		tb.Fatalf("jwt.MintUnknownKid: %v", err)
	}
	return tok
}

// MintHS256 signs an HMAC-SHA256 JWT (useful for testing HS256 downgrade rejection).
func (f *FakeOIDC) MintHS256(tb testing.TB, secret string, opts TokenOptions) string {
	tb.Helper()
	claims := f.buildClaims(opts)
	tok, err := SignHS256(secret, claims)
	if err != nil {
		tb.Fatalf("jwt.MintHS256: %v", err)
	}
	return tok
}

// MintAlgNone creates an unsigned JWT with alg="none" for negative security testing.
func (f *FakeOIDC) MintAlgNone(tb testing.TB, opts TokenOptions) string {
	tb.Helper()
	claims := f.buildClaims(opts)
	hdrBytes, err := json.Marshal(map[string]string{hdrAlg: algNone, hdrTyp: jwtTyp})
	if err != nil {
		tb.Fatalf("jwt.MintAlgNone: marshal header: %v", err)
	}
	claimsBytes, err := json.Marshal(claims)
	if err != nil {
		tb.Fatalf("jwt.MintAlgNone: marshal claims: %v", err)
	}
	return base64.RawURLEncoding.EncodeToString(hdrBytes) + "." +
		base64.RawURLEncoding.EncodeToString(claimsBytes) + "."
}

func (f *FakeOIDC) buildClaims(opts TokenOptions) map[string]any {
	now := opts.IssuedAt
	if now.IsZero() {
		now = time.Now()
	}
	expDur := opts.ExpiresIn
	if expDur == 0 {
		expDur = time.Hour
	}
	iss := opts.Issuer
	if iss == "" {
		iss = f.Issuer()
	}
	sub := opts.Subject
	if sub == "" {
		sub = "test-user"
	}
	claims := map[string]any{
		"iss": iss,
		"sub": sub,
		"iat": now.Unix(),
		"exp": now.Add(expDur).Unix(),
	}
	if opts.Audience != "" {
		claims["aud"] = opts.Audience
	}
	if opts.TokenType != "" {
		claims["type"] = opts.TokenType
	}
	if len(opts.Scopes) > 0 {
		claims["scopes"] = opts.Scopes
	}
	for k, v := range opts.Extra {
		claims[k] = v
	}
	return claims
}

func (f *FakeOIDC) handleDiscovery(w http.ResponseWriter, _ *http.Request) {
	base := f.Issuer()
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(map[string]any{
		"issuer":                                base,
		"jwks_uri":                              base + "/.well-known/jwks.json",
		"authorization_endpoint":                base + "/oauth/authorize",
		"token_endpoint":                        base + "/oauth/token",
		"id_token_signing_alg_values_supported": []string{algRS256},
	}); err != nil {
		return
	}
}

func (f *FakeOIDC) handleJWKS(w http.ResponseWriter, _ *http.Request) {
	f.jwksCount.Add(1)
	f.mu.RLock()
	jwks := make([]RSAJWK, 0, len(f.keyOrder))
	for _, kid := range f.keyOrder {
		if priv, ok := f.keys[kid]; ok {
			jwks = append(jwks, PublicKeyToJWK(&priv.PublicKey, kid))
		}
	}
	f.mu.RUnlock()

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(map[string]any{"keys": jwks}); err != nil {
		return
	}
}

// PublicKeyToJWK converts an RSA public key into an RFC 7517 RSAJWK.
func PublicKeyToJWK(pub *rsa.PublicKey, kid string) RSAJWK {
	return RSAJWK{
		Kty: "RSA",
		Kid: kid,
		Alg: algRS256,
		Use: "sig",
		N:   base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
		E:   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
	}
}

// SignRS256 creates an RSASSA-PKCS1-v1_5 SHA-256 signed JWT string.
func SignRS256(priv *rsa.PrivateKey, kid string, claims map[string]any) (string, error) {
	if priv == nil {
		return "", fmt.Errorf("nil rsa private key")
	}
	hdr := map[string]string{hdrAlg: algRS256, hdrTyp: jwtTyp}
	if kid != "" {
		hdr["kid"] = kid
	}
	hdrBytes, err := json.Marshal(hdr)
	if err != nil {
		return "", fmt.Errorf("marshal jwt header: %w", err)
	}
	claimsBytes, err := json.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("marshal jwt claims: %w", err)
	}
	signingInput := base64.RawURLEncoding.EncodeToString(hdrBytes) + "." +
		base64.RawURLEncoding.EncodeToString(claimsBytes)
	digest := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, digest[:])
	if err != nil {
		return "", fmt.Errorf("sign rs256: %w", err)
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// SignHS256 creates an HMAC-SHA256 signed JWT string.
func SignHS256(secret string, claims map[string]any) (string, error) {
	hdrBytes, err := json.Marshal(map[string]string{hdrAlg: algHS256, hdrTyp: jwtTyp})
	if err != nil {
		return "", fmt.Errorf("marshal jwt header: %w", err)
	}
	claimsBytes, err := json.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("marshal jwt claims: %w", err)
	}
	signingInput := base64.RawURLEncoding.EncodeToString(hdrBytes) + "." +
		base64.RawURLEncoding.EncodeToString(claimsBytes)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(signingInput))
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil)), nil
}
