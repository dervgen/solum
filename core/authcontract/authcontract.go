// Package authcontract defines zero-dependency authentication and OIDC state
// contracts shared across middleware and storage modules.
package authcontract

import (
	"context"
	"errors"
	"time"
)

// ErrInvalidState indicates a missing, expired, or already-consumed OAuth state parameter.
var ErrInvalidState = errors.New("oidcsso: invalid or expired state")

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

// AuthState stores ephemeral PKCE and redirect bindings keyed by OAuth state.
type AuthState struct {
	ExpiresAt     time.Time `json:"expires_at"`
	CodeVerifier  string    `json:"code_verifier"`
	Nonce         string    `json:"nonce"`
	RedirectAfter string    `json:"redirect_after"`
}

// StateStore atomically saves and single-use consumes OAuth authorization state.
type StateStore interface {
	Save(ctx context.Context, state string, record AuthState, ttl time.Duration) error
	Consume(ctx context.Context, state string) (*AuthState, error)
}
