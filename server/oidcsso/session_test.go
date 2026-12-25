package oidcsso_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/dervgen/solum/server/oidcsso"
)

func TestSessionCodecSealUnsealAndExpiration(t *testing.T) {
	if _, err := oidcsso.NewSessionCodec("", false); !errors.Is(err, oidcsso.ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig when key missing and ephemeral disabled, got %v", err)
	}
	if _, err := oidcsso.NewSessionCodec("not-hex", false); !errors.Is(err, oidcsso.ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for bad hex key, got %v", err)
	}

	codec, err := oidcsso.NewSessionCodec(strings.Repeat("ab", 32), false)
	if err != nil {
		t.Fatalf("NewSessionCodec: %v", err)
	}

	valid := &oidcsso.Session{
		ExpiresAt:    time.Now().UTC().Add(10 * time.Minute),
		AccessToken:  "at_valid_123",
		RefreshToken: "rt_valid_456",
		UserInfo:     oidcsso.UserInfo{Subject: "u-1", Email: "alice@example.com"},
	}
	sealed, err := codec.Seal(valid)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	got, err := codec.Unseal(sealed)
	if err != nil {
		t.Fatalf("Unseal: %v", err)
	}
	if got.AccessToken != valid.AccessToken || got.UserInfo.Subject != "u-1" {
		t.Fatalf("unexpected unsealed session: %+v", got)
	}

	// Tampered token must fail authentication.
	tampered := sealed[:len(sealed)-2] + "AA"
	if tampered == sealed {
		tampered = sealed[:len(sealed)-2] + "BB"
	}
	if _, err := codec.Unseal(tampered); !errors.Is(err, oidcsso.ErrSessionInvalid) {
		t.Fatalf("expected ErrSessionInvalid for tampered token, got %v", err)
	}

	// Expired session fails Unseal with ErrSessionExpired, succeeds via UnsealAllowExpired.
	expired := &oidcsso.Session{
		ExpiresAt:    time.Now().UTC().Add(-time.Minute),
		AccessToken:  "at_expired",
		RefreshToken: "rt_refreshable",
	}
	sealedExpired, err := codec.Seal(expired)
	if err != nil {
		t.Fatalf("Seal expired: %v", err)
	}
	if _, err := codec.Unseal(sealedExpired); !errors.Is(err, oidcsso.ErrSessionExpired) {
		t.Fatalf("expected ErrSessionExpired, got %v", err)
	}
	recovered, err := codec.UnsealAllowExpired(sealedExpired)
	if err != nil || recovered.RefreshToken != "rt_refreshable" {
		t.Fatalf("UnsealAllowExpired failed: sess=%+v err=%v", recovered, err)
	}

	// Ephemeral codec round-trip works.
	ephemeral, err := oidcsso.NewSessionCodec("", true)
	if err != nil {
		t.Fatalf("ephemeral NewSessionCodec: %v", err)
	}
	if _, err := ephemeral.Seal(&oidcsso.Session{ExpiresAt: time.Now().UTC().Add(time.Minute), AccessToken: "at_eph"}); err != nil {
		t.Fatalf("ephemeral Seal: %v", err)
	}
}
