package deviceauth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"
)

const (
	// DefaultUserCodeAlphabet omits visually ambiguous characters (0/O/1/I).
	// Length is 32 so byte modulo indexing has zero bias.
	DefaultUserCodeAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	// DefaultUserCodeLength is the total number of characters before hyphen formatting.
	DefaultUserCodeLength = 8
)

var userCodePattern = regexp.MustCompile(`^[A-Z0-9]{4}-[A-Z0-9]{4}$`)

// GenerateHexID returns prefix followed by numBytes of cryptographically random lowercase hex.
func GenerateHexID(prefix string, numBytes int) (string, error) {
	if numBytes <= 0 {
		return "", errors.New("deviceauth: numBytes must be positive")
	}
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return prefix + hex.EncodeToString(buf), nil
}

// GenerateUserCode creates a human-readable XXXX-XXXX pairing code using crypto/rand.
func GenerateUserCode() (string, error) {
	var b [DefaultUserCodeLength]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	var out strings.Builder
	out.Grow(DefaultUserCodeLength + 1)
	for i := range DefaultUserCodeLength {
		if i == DefaultUserCodeLength/2 {
			out.WriteByte('-')
		}
		out.WriteByte(DefaultUserCodeAlphabet[int(b[i])%len(DefaultUserCodeAlphabet)])
	}
	return out.String(), nil
}

// NormalizeUserCode trims surrounding whitespace and uppercases a pairing code.
func NormalizeUserCode(code string) string {
	return strings.ToUpper(strings.TrimSpace(code))
}

// ValidateUserCode verifies that code matches the canonical XXXX-XXXX format.
func ValidateUserCode(code string) error {
	if !userCodePattern.MatchString(NormalizeUserCode(code)) {
		return fmt.Errorf("deviceauth: invalid user_code %q", code)
	}
	return nil
}

// HashToken returns the lowercase SHA-256 hex digest of a raw bearer token.
func HashToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// ConstantTimeMatchHash compares the SHA-256 digest of raw against wantHash in constant time.
func ConstantTimeMatchHash(raw, wantHash string) bool {
	if wantHash == "" {
		return false
	}
	gotHash := HashToken(raw)
	return subtle.ConstantTimeCompare([]byte(gotHash), []byte(wantHash)) == 1
}

// ValidateServerURL ensures clients only connect to HTTPS origins (HTTP allowed on loopback only).
// Control characters, userinfo, query strings, and fragments are rejected.
func ValidateServerURL(raw string) (string, error) {
	return validateURL(raw, false)
}

func validateEndpointURL(raw string) error {
	_, err := validateURL(raw, true)
	return err
}

func validateURL(raw string, allowQuery bool) (string, error) {
	for i := range len(raw) {
		if raw[i] < 0x20 || raw[i] == 0x7f {
			return "", errors.New("deviceauth: server URL must not contain control characters")
		}
	}
	trimmed := strings.TrimRight(strings.TrimSpace(raw), "/")
	if trimmed == "" {
		return "", errors.New("deviceauth: server URL is required")
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("deviceauth: invalid server URL %q", raw)
	}
	if u.User != nil || u.Fragment != "" || (!allowQuery && u.RawQuery != "") {
		return "", errors.New("deviceauth: server URL must not include userinfo, query, or fragment")
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "https":
	case "http":
		host := strings.Trim(strings.ToLower(u.Hostname()), "[]")
		if host != "localhost" {
			ip := net.ParseIP(host)
			if ip == nil || !ip.IsLoopback() {
				return "", errors.New("deviceauth: server URL must use https:// (http:// permitted on loopback only)")
			}
		}
	default:
		return "", fmt.Errorf("deviceauth: unsupported server URL scheme %q", u.Scheme)
	}
	u.Scheme = scheme
	u.Host = strings.ToLower(u.Host)
	return strings.TrimRight(u.String(), "/"), nil
}

// FormatVerificationURI appends verifyPath and a query-escaped user code to baseURL.
func FormatVerificationURI(baseURL, verifyPath, userCode string) string {
	base := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	p := strings.TrimSpace(verifyPath)
	if p != "" && !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return base + p + "?code=" + url.QueryEscape(NormalizeUserCode(userCode))
}
