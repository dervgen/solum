package authmw

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestAuthenticator_RevokesByAppIDAndMachineID(t *testing.T) {
	secret := []byte("test-solum-pr335-secret-key-32b!")
	now := time.Now().UTC()

	signToken := func(claims Claims) string {
		t.Helper()
		tok := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
		signed, err := tok.SignedString(secret)
		if err != nil {
			t.Fatalf("SignedString: %v", err)
		}
		return signed
	}

	checker := RevocationCheckFunc(func(_ context.Context, _ string, subject string, _ time.Time) (bool, error) {
		if subject == "app-err-1" {
			return false, errors.New("redis down")
		}
		return subject == "app-revoked-1" || subject == "machine-revoked-9", nil
	})
	auth := NewAuthenticator(Config{
		JWTSecret:  secret,
		Revocation: checker,
	})
	defer auth.Close()

	// Revoked app_id on user token must be rejected.
	tok1 := signToken(Claims{
		RegisteredClaims: jwt.RegisteredClaims{
			IssuedAt:  jwt.NewNumericDate(now.Add(-time.Minute)),
			ExpiresAt: jwt.NewNumericDate(now.Add(time.Hour)),
		},
		Subject: "user-clean-1",
		AppID:   "app-revoked-1",
		Type:    PrincipalTypeUser,
	})
	if _, _, err := auth.VerifyToken(context.Background(), tok1); err == nil {
		t.Fatal("expected revoked app_id token to fail")
	}

	// Revoked machine_id on agent token must be rejected.
	tok2 := signToken(Claims{
		RegisteredClaims: jwt.RegisteredClaims{
			IssuedAt:  jwt.NewNumericDate(now.Add(-time.Minute)),
			ExpiresAt: jwt.NewNumericDate(now.Add(time.Hour)),
		},
		Subject:   "colab-agent:node-9",
		MachineID: "machine-revoked-9",
		NodeName:  "colab-node-9",
		AgentType: "colab_agent",
		Type:      PrincipalTypeApp,
	})
	if _, _, err := auth.VerifyToken(context.Background(), tok2); err == nil {
		t.Fatal("expected revoked machine_id token to fail")
	}

	// Error checking app_id revocation fails closed.
	tok3 := signToken(Claims{
		RegisteredClaims: jwt.RegisteredClaims{
			IssuedAt:  jwt.NewNumericDate(now.Add(-time.Minute)),
			ExpiresAt: jwt.NewNumericDate(now.Add(time.Hour)),
		},
		Subject: "user-clean-2",
		AppID:   "app-err-1",
		Type:    PrincipalTypeUser,
	})
	if _, _, err := auth.VerifyToken(context.Background(), tok3); err == nil {
		t.Fatal("expected app_id revocation error to fail closed")
	}
}
