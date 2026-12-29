package authcontract

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"
)

var _ RevocationChecker = RevocationCheckFunc(nil)

func TestRevocationCheckFunc(t *testing.T) {
	now := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	sentinel := errors.New("revocation backend unavailable")

	var gotHash, gotSubject string
	var gotIssuedAt time.Time

	checker := RevocationCheckFunc(func(_ context.Context, tokenSHA256, subject string, issuedAt time.Time) (bool, error) {
		gotHash = tokenSHA256
		gotSubject = subject
		gotIssuedAt = issuedAt
		if subject == "revoked-user" {
			return true, nil
		}
		if subject == "error-user" {
			return false, fmt.Errorf("lookup failed: %w", sentinel)
		}
		return false, nil
	})

	revoked, err := checker.IsRevoked(context.Background(), "abc123", "revoked-user", now)
	if err != nil || !revoked {
		t.Fatalf("IsRevoked(revoked-user) = (%v, %v), want (true, nil)", revoked, err)
	}
	if gotHash != "abc123" || gotSubject != "revoked-user" || !gotIssuedAt.Equal(now) {
		t.Fatalf("captured args mismatch: hash=%q subject=%q issuedAt=%v", gotHash, gotSubject, gotIssuedAt)
	}

	revoked, err = checker.IsRevoked(context.Background(), "def456", "active-user", now)
	if err != nil || revoked {
		t.Fatalf("IsRevoked(active-user) = (%v, %v), want (false, nil)", revoked, err)
	}

	_, err = checker.IsRevoked(context.Background(), "ghi789", "error-user", now)
	if !errors.Is(err, sentinel) {
		t.Fatalf("IsRevoked(error-user) err = %v, want wrapped sentinel", err)
	}
}

func TestAuthStateJSONContract(t *testing.T) {
	expiresAt := time.Date(2026, 12, 29, 12, 30, 0, 0, time.UTC)
	want := AuthState{
		ExpiresAt:     expiresAt,
		CodeVerifier:  "pkce-verifier-value",
		Nonce:         "oidc-nonce-value",
		RedirectAfter: "/dashboard",
	}

	raw, err := json.Marshal(want)
	if err != nil {
		t.Fatalf("marshal AuthState: %v", err)
	}

	var fields map[string]any
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatalf("unmarshal AuthState map: %v", err)
	}
	for _, key := range []string{"expires_at", "code_verifier", "nonce", "redirect_after"} {
		if _, ok := fields[key]; !ok {
			t.Fatalf("expected JSON key %q in %s", key, string(raw))
		}
	}

	var got AuthState
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("unmarshal AuthState: %v", err)
	}
	if !got.ExpiresAt.Equal(want.ExpiresAt) ||
		got.CodeVerifier != want.CodeVerifier ||
		got.Nonce != want.Nonce ||
		got.RedirectAfter != want.RedirectAfter {
		t.Fatalf("round-trip mismatch: got %+v, want %+v", got, want)
	}
}

func TestErrInvalidState(t *testing.T) {
	if ErrInvalidState.Error() != "oidcsso: invalid or expired state" {
		t.Fatalf("ErrInvalidState = %q, want %q", ErrInvalidState.Error(), "oidcsso: invalid or expired state")
	}
	wrapped := fmt.Errorf("consume state: %w", ErrInvalidState)
	if !errors.Is(wrapped, ErrInvalidState) {
		t.Fatalf("expected errors.Is(wrapped, ErrInvalidState) == true")
	}
}

type stubStateStore struct {
	records map[string]AuthState
}

func (s *stubStateStore) Save(_ context.Context, state string, record AuthState, ttl time.Duration) error {
	if state == "" {
		return ErrInvalidState
	}
	if record.ExpiresAt.IsZero() {
		record.ExpiresAt = time.Now().UTC().Add(ttl)
	}
	s.records[state] = record
	return nil
}

func (s *stubStateStore) Consume(_ context.Context, state string) (*AuthState, error) {
	rec, ok := s.records[state]
	if !ok {
		return nil, ErrInvalidState
	}
	delete(s.records, state)
	if !time.Now().UTC().Before(rec.ExpiresAt) {
		return nil, ErrInvalidState
	}
	return &rec, nil
}

func TestStateStoreContract(t *testing.T) {
	var store StateStore = &stubStateStore{records: make(map[string]AuthState)}
	ctx := context.Background()

	rec := AuthState{
		CodeVerifier:  "verifier-1",
		Nonce:         "nonce-1",
		RedirectAfter: "/home",
	}
	if err := store.Save(ctx, "state-1", rec, time.Minute); err != nil {
		t.Fatalf("Save: %v", err)
	}

	got, err := store.Consume(ctx, "state-1")
	if err != nil {
		t.Fatalf("Consume: %v", err)
	}
	if got.CodeVerifier != rec.CodeVerifier || got.Nonce != rec.Nonce || got.RedirectAfter != rec.RedirectAfter {
		t.Fatalf("consumed record mismatch: got %+v, want %+v", got, rec)
	}

	if _, err := store.Consume(ctx, "state-1"); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("second Consume err = %v, want ErrInvalidState", err)
	}
}
