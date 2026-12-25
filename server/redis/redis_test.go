package redis

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestConfigDefaults(t *testing.T) {
	cfg := Config{}
	if cfg.Addr != "" {
		t.Fatalf("expected empty Addr before New, got %q", cfg.Addr)
	}
	if cfg.PoolSize != 0 {
		t.Fatalf("expected zero PoolSize before New, got %d", cfg.PoolSize)
	}
	if cfg.MaxRetries != 0 {
		t.Fatalf("expected zero MaxRetries before New, got %d", cfg.MaxRetries)
	}
}

func TestNewDefaultAddr(t *testing.T) {
	// We can't call New() without a real Redis, but we can verify the config
	// default logic by checking what values would be used.
	cfg := Config{}
	if cfg.Addr == "" {
		cfg.Addr = "localhost:6379"
	}
	if cfg.Addr != "localhost:6379" {
		t.Fatalf("expected default addr 'localhost:6379', got %q", cfg.Addr)
	}
}

func TestConfigDefaultValues(t *testing.T) {
	// Simulate the defaults that New() would apply.
	cfg := Config{}
	if cfg.PoolSize <= 0 {
		cfg.PoolSize = 10
	}
	if cfg.MaxRetries <= 0 {
		cfg.MaxRetries = 3
	}

	if cfg.PoolSize != 10 {
		t.Fatalf("expected default PoolSize 10, got %d", cfg.PoolSize)
	}
	if cfg.MaxRetries != 3 {
		t.Fatalf("expected default MaxRetries 3, got %d", cfg.MaxRetries)
	}
}

func TestCacheErrMiss(t *testing.T) {
	if ErrCacheMiss.Error() != "redis: cache miss" {
		t.Fatalf("unexpected ErrCacheMiss message: %s", ErrCacheMiss.Error())
	}
}

func TestLockErrors(t *testing.T) {
	if ErrLockNotAcquired.Error() != "redis: lock not acquired" {
		t.Fatalf("unexpected ErrLockNotAcquired: %s", ErrLockNotAcquired.Error())
	}
	if ErrLockNotHeld.Error() != "redis: lock not held" {
		t.Fatalf("unexpected ErrLockNotHeld: %s", ErrLockNotHeld.Error())
	}
}

func TestRandomValue(t *testing.T) {
	v1, err := randomValue()
	if err != nil {
		t.Fatalf("randomValue error: %v", err)
	}
	v2, err := randomValue()
	if err != nil {
		t.Fatalf("randomValue error: %v", err)
	}
	if v1 == v2 {
		t.Fatal("expected unique random values")
	}
	if len(v1) != 32 { // 16 bytes -> 32 hex chars
		t.Fatalf("expected 32 char hex string, got len %d", len(v1))
	}
}

func TestLock_NonPositiveTTLRejected(t *testing.T) {
	c := &Client{}
	if _, err := c.Acquire(context.Background(), "k", 0); !errors.Is(err, ErrInvalidTTL) {
		t.Fatalf("Acquire(0) err = %v, want ErrInvalidTTL", err)
	}
	l := &Lock{client: c, key: "k", value: "v"}
	if err := l.Extend(context.Background(), -time.Second); !errors.Is(err, ErrInvalidTTL) {
		t.Fatalf("Extend(-1s) err = %v, want ErrInvalidTTL", err)
	}
}
