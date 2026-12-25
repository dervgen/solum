// Package uuidv7 generates RFC 9562 time-ordered UUIDv7 identifiers using crypto/rand.
package uuidv7

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"time"
)

// NewBytes returns a 16-byte RFC 9562 UUIDv7 (48-bit Unix millisecond timestamp,
// version 7, RFC 4122/9562 variant, and random entropy).
func NewBytes() ([16]byte, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return b, fmt.Errorf("uuidv7: entropy: %w", err)
	}
	ms := uint64(time.Now().UTC().UnixMilli()) //nolint:gosec // current UTC timestamp is non-negative
	var ts [8]byte
	binary.BigEndian.PutUint64(ts[:], ms)
	copy(b[0:6], ts[2:8])
	b[6] = (b[6] & 0x0f) | 0x70 // version 7
	b[8] = (b[8] & 0x3f) | 0x80 // RFC 4122/9562 variant
	return b, nil
}

// NewHex returns a 32-character lowercase hex RFC 9562 UUIDv7 identifier.
func NewHex() (string, error) {
	b, err := NewBytes()
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// NewString returns a canonical hyphenated 36-character RFC 9562 UUIDv7 string.
func NewString() (string, error) {
	b, err := NewBytes()
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}
