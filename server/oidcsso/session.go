package oidcsso

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// ErrSessionExpired indicates a syntactically valid session cookie whose ExpiresAt has passed.
var ErrSessionExpired = errors.New("oidcsso: session expired")

const (
	aes256KeyBytes           = 32
	maxStatelessCookieBytes  = 3800
	redisSessionCookiePrefix = "sid:"
	redisSessionKeyPrefix    = "oidcsso:session:"
)

// Session holds the authenticated OIDC tokens and identity metadata sealed into cookies.
type Session struct {
	ExpiresAt    time.Time `json:"exp"`
	AccessToken  string    `json:"at"`
	RefreshToken string    `json:"rt,omitempty"`
	IDToken      string    `json:"it,omitempty"`
	UserInfo     UserInfo  `json:"u"`
}

// SessionCodec encrypts and authenticates browser sessions with AES-256-GCM.
type SessionCodec struct {
	aead cipher.AEAD
}

// NewSessionCodec constructs an AES-256-GCM SessionCodec from a 64-char hex key
// (or a process-ephemeral random key when allowEphemeral is true).
func NewSessionCodec(keyHex string, allowEphemeral bool) (*SessionCodec, error) {
	trimmed := strings.TrimSpace(keyHex)
	var key []byte
	switch {
	case trimmed != "":
		decoded, err := hex.DecodeString(trimmed)
		if err != nil || len(decoded) != aes256KeyBytes {
			return nil, fmt.Errorf("session_key_hex must decode to %d bytes: %w", aes256KeyBytes, ErrInvalidConfig)
		}
		key = decoded
	case allowEphemeral:
		key = make([]byte, aes256KeyBytes)
		if _, err := rand.Read(key); err != nil {
			return nil, fmt.Errorf("generate ephemeral session key: %w", err)
		}
	default:
		return nil, fmt.Errorf("session_key_hex is required unless AllowEphemeralKey is enabled: %w", ErrInvalidConfig)
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("create AES cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("create GCM cipher: %w", err)
	}
	return &SessionCodec{aead: aead}, nil
}

// Seal encrypts sess into a compact URL-safe token string.
func (sc *SessionCodec) Seal(sess *Session) (string, error) {
	if sc == nil || sc.aead == nil || sess == nil || sess.AccessToken == "" {
		return "", ErrSessionInvalid
	}
	//nolint:gosec // G117: serializing session tokens immediately prior to AES-256-GCM authenticated encryption
	payload, err := json.Marshal(sess)
	if err != nil {
		return "", fmt.Errorf("marshal session: %w", err)
	}
	nonce := make([]byte, sc.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("generate session nonce: %w", err)
	}
	ciphertext := sc.aead.Seal(nonce, nonce, payload, nil)
	return base64.RawURLEncoding.EncodeToString(ciphertext), nil
}

// Unseal decrypts and validates expiration on a sealed session cookie value.
func (sc *SessionCodec) Unseal(encoded string) (*Session, error) {
	sess, err := sc.unsealRaw(encoded)
	if err != nil {
		return nil, err
	}
	if !time.Now().UTC().Before(sess.ExpiresAt) {
		return nil, fmt.Errorf("%w: %w", ErrSessionInvalid, ErrSessionExpired)
	}
	return sess, nil
}

// UnsealAllowExpired decrypts and verifies authentication on a sealed session
// cookie value without rejecting expired sessions so refresh flows can read RefreshToken.
func (sc *SessionCodec) UnsealAllowExpired(encoded string) (*Session, error) {
	return sc.unsealRaw(encoded)
}

func (sc *SessionCodec) unsealRaw(encoded string) (*Session, error) {
	if sc == nil || sc.aead == nil || strings.TrimSpace(encoded) == "" {
		return nil, ErrSessionInvalid
	}
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil || len(raw) <= sc.aead.NonceSize() {
		return nil, ErrSessionInvalid
	}
	nonce := raw[:sc.aead.NonceSize()]
	ciphertext := raw[sc.aead.NonceSize():]
	plaintext, err := sc.aead.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, ErrSessionInvalid
	}
	var sess Session
	if err := json.Unmarshal(plaintext, &sess); err != nil {
		return nil, ErrSessionInvalid
	}
	if sess.AccessToken == "" {
		return nil, ErrSessionInvalid
	}
	return &sess, nil
}
