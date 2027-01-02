package authmw

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestRequireAudienceWithEmptyExpectedAudienceFailsClosed(t *testing.T) {
	t.Parallel()

	secret := []byte("0123456789abcdef0123456789abcdef")
	verifier := NewAuthenticator(Config{
		JWTSecret: secret,
		// Audience intentionally empty while RequireAudience=true (misconfiguration fail-closed).
		RequireAudience: true,
	})
	tok := jwt.NewWithClaims(jwt.SigningMethodHS256, &Claims{
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   "user-1",
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(5 * time.Minute)),
		},
	})
	raw, err := tok.SignedString(secret)
	if err != nil {
		t.Fatalf("sign token: %v", err)
	}
	if _, _, err := verifier.VerifyToken(context.Background(), raw); err == nil {
		t.Fatal("expected VerifyToken to fail closed when RequireAudience=true even with empty Audience")
	}
	req := httptest.NewRequest(http.MethodGet, "/api/protected", http.NoBody)
	req.Header.Set("Authorization", "Bearer "+raw)
	rec := httptest.NewRecorder()
	verifier.MiddlewareHTTP(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})).ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when RequireAudience=true fails closed, got %d", rec.Code)
	}
}
