package jwt_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/dervgen/solum/testkit/jwt"
)

func TestFakeOIDCDiscoveryJWKSAndRotation(t *testing.T) {
	t.Parallel()
	oidc := jwt.NewFakeOIDC(t)

	resp, err := http.Get(oidc.JWKSURL())
	if err != nil {
		t.Fatalf("get jwks: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	var doc struct {
		Keys []jwt.RSAJWK `json:"keys"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		t.Fatalf("decode jwks: %v", err)
	}
	if len(doc.Keys) != 1 || doc.Keys[0].Kid != oidc.ActiveKid() {
		t.Fatalf("unexpected initial jwks: %+v", doc.Keys)
	}
	if oidc.JWKSFetchCount() != 1 {
		t.Fatalf("expected JWKSFetchCount=1, got %d", oidc.JWKSFetchCount())
	}

	// Rotate with keepPrevious=true -> 2 keys published, activeKid updated.
	oidc.RotateKey(t, "testkit-key-2", true)
	if oidc.ActiveKid() != "testkit-key-2" {
		t.Fatalf("expected active kid testkit-key-2, got %s", oidc.ActiveKid())
	}
	resp2, err := http.Get(oidc.JWKSURL())
	if err != nil {
		t.Fatalf("get jwks after rotation: %v", err)
	}
	defer resp2.Body.Close()
	doc.Keys = nil
	if err := json.NewDecoder(resp2.Body).Decode(&doc); err != nil {
		t.Fatalf("decode rotated jwks: %v", err)
	}
	if len(doc.Keys) != 2 {
		t.Fatalf("expected 2 keys after zero-downtime rotation, got %d", len(doc.Keys))
	}

	tok := oidc.MintRS256(t, jwt.TokenOptions{
		Subject:  "alice",
		Audience: "example-api",
		Scopes:   []string{"read", "write"},
	})
	if len(strings.Split(tok, ".")) != 3 {
		t.Fatalf("expected 3 JWT segments")
	}

	noneTok := oidc.MintAlgNone(t, jwt.TokenOptions{Subject: "mallory"})
	if !strings.HasSuffix(noneTok, ".") {
		t.Fatalf("expected empty signature on alg:none token")
	}
}
