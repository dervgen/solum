package envelope

import (
	"bytes"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

func TestSealedBoxRoundTripAndAuthFailures(t *testing.T) {
	priv, pubB64, err := GenerateSealingKeypair()
	if err != nil {
		t.Fatalf("GenerateSealingKeypair: %v", err)
	}
	encodedPriv := EncodeSealingPrivateKey(priv)
	decodedPriv, err := DecodeSealingPrivateKey(encodedPriv)
	if err != nil {
		t.Fatalf("DecodeSealingPrivateKey: %v", err)
	}

	secret := []byte(`{"provider":"gitlab","token":"glpat-test-secret-value"}`)
	box, err := SealToPublicKey(pubB64, "git_account:agt_1", secret)
	if err != nil {
		t.Fatalf("SealToPublicKey: %v", err)
	}
	plain, err := OpenSealedBox(decodedPriv, "git_account:agt_1", box)
	if err != nil {
		t.Fatalf("OpenSealedBox: %v", err)
	}
	if !bytes.Equal(plain, secret) {
		t.Fatalf("round-trip mismatch: got %q, want %q", plain, secret)
	}

	// Empty domainInfo rejected on both seal and open.
	if _, err := SealToPublicKey(pubB64, "", secret); !errors.Is(err, ErrInvalidSealedBox) {
		t.Fatalf("expected ErrInvalidSealedBox on empty domain seal, got %v", err)
	}
	if _, err := OpenSealedBox(decodedPriv, " ", box); !errors.Is(err, ErrInvalidSealedBox) {
		t.Fatalf("expected ErrInvalidSealedBox on empty domain open, got %v", err)
	}

	// Wrong domain must fail authentication.
	if _, err := OpenSealedBox(decodedPriv, "git_account:agt_2", box); !errors.Is(err, ErrInvalidSealedBox) {
		t.Fatalf("expected ErrInvalidSealedBox on wrong domain, got %v", err)
	}

	// Wrong recipient private key and nil key must fail.
	otherPriv, _, err := GenerateSealingKeypair()
	if err != nil {
		t.Fatalf("GenerateSealingKeypair other: %v", err)
	}
	if _, err := OpenSealedBox(otherPriv, "git_account:agt_1", box); !errors.Is(err, ErrInvalidSealedBox) {
		t.Fatalf("expected ErrInvalidSealedBox on wrong key, got %v", err)
	}
	if _, err := OpenSealedBox(nil, "git_account:agt_1", box); !errors.Is(err, ErrInvalidSealingKey) {
		t.Fatalf("expected ErrInvalidSealingKey on nil key, got %v", err)
	}

	// Tampered ciphertext, nonce, salt, ephemeral_pub, version, and alg must all fail.
	ctBytes, _ := base64.StdEncoding.DecodeString(box.Ciphertext)
	ctBytes[0] ^= 0xff
	badBox := box
	badBox.Ciphertext = base64.StdEncoding.EncodeToString(ctBytes)
	if _, err := OpenSealedBox(decodedPriv, "git_account:agt_1", badBox); !errors.Is(err, ErrInvalidSealedBox) {
		t.Fatalf("expected ErrInvalidSealedBox on tampered ciphertext, got %v", err)
	}
	badNonce := box
	badNonce.Nonce = base64.StdEncoding.EncodeToString(make([]byte, 12))
	if _, err := OpenSealedBox(decodedPriv, "git_account:agt_1", badNonce); !errors.Is(err, ErrInvalidSealedBox) {
		t.Fatalf("expected ErrInvalidSealedBox on tampered nonce, got %v", err)
	}
	badSalt := box
	badSalt.Salt = base64.StdEncoding.EncodeToString(make([]byte, 32))
	if _, err := OpenSealedBox(decodedPriv, "git_account:agt_1", badSalt); !errors.Is(err, ErrInvalidSealedBox) {
		t.Fatalf("expected ErrInvalidSealedBox on tampered salt, got %v", err)
	}
	badVer := box
	badVer.Version = 2
	if _, err := OpenSealedBox(decodedPriv, "git_account:agt_1", badVer); !errors.Is(err, ErrInvalidSealedBox) {
		t.Fatalf("expected ErrInvalidSealedBox on bad version, got %v", err)
	}
	// Newlines inside base64 and oversized ciphertext rejected before allocation.
	nlBox := box
	nlBox.Nonce = box.Nonce[:4] + "\n" + box.Nonce[4:]
	if _, err := OpenSealedBox(decodedPriv, "git_account:agt_1", nlBox); !errors.Is(err, ErrInvalidSealedBox) {
		t.Fatalf("expected ErrInvalidSealedBox on newline base64, got %v", err)
	}
	hugeBox := box
	hugeBox.Ciphertext = strings.Repeat("A", base64.StdEncoding.EncodedLen(MaxSealedPlaintextBytes+16)+4)
	if _, err := OpenSealedBox(decodedPriv, "git_account:agt_1", hugeBox); !errors.Is(err, ErrInvalidSealedBox) {
		t.Fatalf("expected ErrInvalidSealedBox on oversized ciphertext, got %v", err)
	}

	// Low-order X25519 public key (all-zero) must return ErrInvalidSealingKey.
	lowOrder := base64.StdEncoding.EncodeToString(make([]byte, 32))
	if _, err := SealToPublicKey(lowOrder, "git_account:agt_1", secret); !errors.Is(err, ErrInvalidSealingKey) {
		t.Fatalf("expected ErrInvalidSealingKey for low-order X25519 pubkey, got %v", err)
	}

	// SealJSONToPublicKey round-trip and exact max size boundary.
	jbox, err := SealJSONToPublicKey(pubB64, "ssh_key:stki_1", map[string]string{"k": "v"})
	if err != nil {
		t.Fatalf("SealJSONToPublicKey: %v", err)
	}
	if _, err := OpenSealedBox(decodedPriv, "ssh_key:stki_1", jbox); err != nil {
		t.Fatalf("OpenSealedBox json: %v", err)
	}
	exactMax := make([]byte, MaxSealedPlaintextBytes)
	maxBox, err := SealToPublicKey(pubB64, "d", exactMax)
	if err != nil {
		t.Fatalf("SealToPublicKey exact max: %v", err)
	}
	if got, err := OpenSealedBox(decodedPriv, "d", maxBox); err != nil || len(got) != MaxSealedPlaintextBytes {
		t.Fatalf("OpenSealedBox exact max failed: len=%d err=%v", len(got), err)
	}
	// Empty or oversized plaintext rejected.
	if _, err := SealToPublicKey(pubB64, "d", nil); err == nil {
		t.Fatal("expected error for empty plaintext")
	}
	oversized := make([]byte, MaxSealedPlaintextBytes+1)
	if _, err := SealToPublicKey(pubB64, "d", oversized); err == nil {
		t.Fatal("expected error for oversized plaintext")
	}
}
