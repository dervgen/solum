package envelope

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

const (
	// SealedBoxVersion identifies the current E2E sealed secret envelope format.
	SealedBoxVersion = 1
	// SealedBoxAlg identifies X25519 ECDH + HKDF-SHA256 + AES-256-GCM sealing.
	SealedBoxAlg = "x25519-hkdf-sha256-aes-256-gcm"
	// MaxSealedPlaintextBytes bounds a single sealed secret payload (64 KiB).
	MaxSealedPlaintextBytes = 64 * 1024

	sealedKeyBytes   = 32
	sealedSaltBytes  = 32
	sealedNonceBytes = 12
	sealedGCMTagLen  = 16
)

var (
	// ErrInvalidSealingKey indicates a malformed or wrong-curve X25519 key.
	ErrInvalidSealingKey = errors.New("envelope: invalid X25519 sealing key")
	// ErrInvalidSealedBox indicates a malformed, oversized, or tampered SealedBox.
	ErrInvalidSealedBox = errors.New("envelope: invalid or undecryptable sealed box")
)

// SealedBox carries a secret encrypted to a recipient agent's X25519 public key so
// the control plane can relay it without persisting or reading plaintext after sealing.
type SealedBox struct {
	Version      int    `json:"version"`
	Alg          string `json:"alg"`
	EphemeralPub string `json:"ephemeral_pub"`
	Salt         string `json:"salt"`
	Nonce        string `json:"nonce"`
	Ciphertext   string `json:"ciphertext"`
}

func decodeStrictFixed(raw string, wantLen int, sentinel error) ([]byte, error) {
	if strings.ContainsAny(raw, "\r\n") || len(raw) != base64.StdEncoding.EncodedLen(wantLen) {
		return nil, sentinel
	}
	b, err := base64.StdEncoding.Strict().DecodeString(raw)
	if err != nil || len(b) != wantLen {
		clear(b)
		return nil, sentinel
	}
	return b, nil
}

func decodeStrictBounded(raw string, minLen, maxLen int) ([]byte, error) {
	if strings.ContainsAny(raw, "\r\n") || raw == "" || len(raw) > base64.StdEncoding.EncodedLen(maxLen) {
		return nil, ErrInvalidSealedBox
	}
	b, err := base64.StdEncoding.Strict().DecodeString(raw)
	if err != nil || len(b) < minLen || len(b) > maxLen {
		clear(b)
		return nil, ErrInvalidSealedBox
	}
	return b, nil
}

// GenerateSealingKeypair generates a fresh X25519 keypair for E2E sealed secret intake.
func GenerateSealingKeypair() (priv *ecdh.PrivateKey, pubB64 string, err error) {
	priv, err = ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, "", fmt.Errorf("envelope: generate X25519 keypair: %w", err)
	}
	return priv, base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes()), nil
}

// EncodeSealingPrivateKey encodes an X25519 private key as base64 for 0600 local storage.
func EncodeSealingPrivateKey(priv *ecdh.PrivateKey) string {
	if priv == nil {
		return ""
	}
	b := priv.Bytes()
	defer clear(b)
	return base64.StdEncoding.EncodeToString(b)
}

// DecodeSealingPrivateKey decodes a strict base64-encoded 32-byte X25519 private key.
func DecodeSealingPrivateKey(raw string) (*ecdh.PrivateKey, error) {
	b, err := decodeStrictFixed(strings.TrimSpace(raw), sealedKeyBytes, ErrInvalidSealingKey)
	if err != nil {
		return nil, ErrInvalidSealingKey
	}
	defer clear(b)
	priv, err := ecdh.X25519().NewPrivateKey(b)
	if err != nil {
		return nil, ErrInvalidSealingKey
	}
	return priv, nil
}

// DecodeSealingPublicKey decodes a strict base64-encoded 32-byte X25519 public key.
func DecodeSealingPublicKey(raw string) (*ecdh.PublicKey, error) {
	b, err := decodeStrictFixed(strings.TrimSpace(raw), sealedKeyBytes, ErrInvalidSealingKey)
	if err != nil {
		return nil, ErrInvalidSealingKey
	}
	pub, err := ecdh.X25519().NewPublicKey(b)
	if err != nil {
		return nil, ErrInvalidSealingKey
	}
	return pub, nil
}

func sealedAAD(domainInfo string, ephPub, recipientPub []byte) []byte {
	var b []byte
	b = append(b, []byte("graft-sealed-v1:")...)
	b = append(b, []byte(domainInfo)...)
	b = append(b, ':')
	b = append(b, ephPub...)
	b = append(b, ':')
	b = append(b, recipientPub...)
	return b
}

// SealToPublicKey encrypts plaintext to recipientPubB64 using an ephemeral X25519 keypair,
// HKDF-SHA256, and AES-256-GCM bound to non-empty domainInfo and both public keys.
func SealToPublicKey(recipientPubB64, domainInfo string, plaintext []byte) (SealedBox, error) {
	if strings.TrimSpace(domainInfo) == "" {
		return SealedBox{}, fmt.Errorf("%w: empty domain info", ErrInvalidSealedBox)
	}
	if len(plaintext) == 0 || len(plaintext) > MaxSealedPlaintextBytes {
		return SealedBox{}, fmt.Errorf("%w: plaintext length %d out of range", ErrInvalidSealedBox, len(plaintext))
	}
	recipientPub, err := DecodeSealingPublicKey(recipientPubB64)
	if err != nil {
		return SealedBox{}, err
	}
	ephPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return SealedBox{}, fmt.Errorf("envelope: generate ephemeral key: %w", err)
	}
	shared, err := ephPriv.ECDH(recipientPub)
	if err != nil {
		return SealedBox{}, fmt.Errorf("%w: ecdh exchange: %w", ErrInvalidSealingKey, err)
	}
	defer clear(shared)

	salt := make([]byte, sealedSaltBytes)
	if _, err := rand.Read(salt); err != nil {
		return SealedBox{}, err
	}
	derived, err := hkdf.Key(sha256.New, shared, salt, SealedBoxAlg+":"+domainInfo, 32)
	if err != nil {
		return SealedBox{}, fmt.Errorf("envelope: derive sealed key: %w", err)
	}
	defer clear(derived)

	block, err := aes.NewCipher(derived)
	if err != nil {
		return SealedBox{}, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return SealedBox{}, err
	}
	nonce := make([]byte, sealedNonceBytes)
	if _, err := rand.Read(nonce); err != nil {
		return SealedBox{}, err
	}
	ephBytes := ephPriv.PublicKey().Bytes()
	aad := sealedAAD(domainInfo, ephBytes, recipientPub.Bytes())
	ct := gcm.Seal(nil, nonce, plaintext, aad)
	return SealedBox{
		Version:      SealedBoxVersion,
		Alg:          SealedBoxAlg,
		EphemeralPub: base64.StdEncoding.EncodeToString(ephBytes),
		Salt:         base64.StdEncoding.EncodeToString(salt),
		Nonce:        base64.StdEncoding.EncodeToString(nonce),
		Ciphertext:   base64.StdEncoding.EncodeToString(ct),
	}, nil
}

// OpenSealedBox decrypts a SealedBox using recipientPriv and verifies non-empty domainInfo binding.
func OpenSealedBox(recipientPriv *ecdh.PrivateKey, domainInfo string, box SealedBox) ([]byte, error) {
	if recipientPriv == nil {
		return nil, ErrInvalidSealingKey
	}
	if strings.TrimSpace(domainInfo) == "" {
		return nil, ErrInvalidSealedBox
	}
	if box.Version != SealedBoxVersion || box.Alg != SealedBoxAlg {
		return nil, ErrInvalidSealedBox
	}
	ephBytes, err := decodeStrictFixed(box.EphemeralPub, sealedKeyBytes, ErrInvalidSealedBox)
	if err != nil {
		return nil, ErrInvalidSealedBox
	}
	ephPub, err := ecdh.X25519().NewPublicKey(ephBytes)
	if err != nil {
		return nil, ErrInvalidSealedBox
	}
	salt, err := decodeStrictFixed(box.Salt, sealedSaltBytes, ErrInvalidSealedBox)
	if err != nil {
		return nil, ErrInvalidSealedBox
	}
	nonce, err := decodeStrictFixed(box.Nonce, sealedNonceBytes, ErrInvalidSealedBox)
	if err != nil {
		return nil, ErrInvalidSealedBox
	}
	ct, err := decodeStrictBounded(box.Ciphertext, sealedGCMTagLen+1, MaxSealedPlaintextBytes+sealedGCMTagLen)
	if err != nil {
		return nil, ErrInvalidSealedBox
	}
	shared, err := recipientPriv.ECDH(ephPub)
	if err != nil {
		return nil, ErrInvalidSealedBox
	}
	defer clear(shared)

	derived, err := hkdf.Key(sha256.New, shared, salt, SealedBoxAlg+":"+domainInfo, 32)
	if err != nil {
		return nil, ErrInvalidSealedBox
	}
	defer clear(derived)

	block, err := aes.NewCipher(derived)
	if err != nil {
		return nil, ErrInvalidSealedBox
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, ErrInvalidSealedBox
	}
	aad := sealedAAD(domainInfo, ephBytes, recipientPriv.PublicKey().Bytes())
	plain, err := gcm.Open(nil, nonce, ct, aad)
	if err != nil {
		return nil, ErrInvalidSealedBox
	}
	return plain, nil
}

// SealJSONToPublicKey marshals v as JSON and encrypts it into a SealedBox.
func SealJSONToPublicKey(recipientPubB64, domainInfo string, v any) (SealedBox, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return SealedBox{}, err
	}
	defer clear(raw)
	return SealToPublicKey(recipientPubB64, domainInfo, raw)
}
