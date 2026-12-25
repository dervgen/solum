package uuidv7

import (
	"encoding/hex"
	"strings"
	"testing"
	"time"
)

func TestNewHexAndString(t *testing.T) {
	h1, err := NewHex()
	if err != nil {
		t.Fatalf("NewHex: %v", err)
	}
	if len(h1) != 32 {
		t.Fatalf("expected 32 hex chars, got %d (%q)", len(h1), h1)
	}
	raw, err := hex.DecodeString(h1)
	if err != nil {
		t.Fatalf("DecodeString: %v", err)
	}
	if raw[6]>>4 != 7 {
		t.Fatalf("expected version 7, got %d", raw[6]>>4)
	}
	if raw[8]>>6 != 2 {
		t.Fatalf("expected RFC 9562 variant 10b, got %02b", raw[8]>>6)
	}

	time.Sleep(2 * time.Millisecond)
	h2, err := NewHex()
	if err != nil {
		t.Fatalf("NewHex second: %v", err)
	}
	if h2 <= h1 {
		t.Fatalf("expected monotonic hex ordering: %q <= %q", h2, h1)
	}

	s, err := NewString()
	if err != nil {
		t.Fatalf("NewString: %v", err)
	}
	if len(s) != 36 || strings.Count(s, "-") != 4 {
		t.Fatalf("unexpected canonical UUIDv7 string %q", s)
	}
}
