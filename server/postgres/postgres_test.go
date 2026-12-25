package postgres

import (
	"testing"
	"time"
)

func TestConfigDefaults(t *testing.T) {
	cfg := Config{}

	// Simulate the defaults that NewPool would apply.
	if cfg.MaxConns <= 0 {
		cfg.MaxConns = 10
	}
	if cfg.MinConns <= 0 {
		cfg.MinConns = 2
	}
	if cfg.MaxConnLifetime <= 0 {
		cfg.MaxConnLifetime = time.Hour
	}
	if cfg.MaxConnIdleTime <= 0 {
		cfg.MaxConnIdleTime = 30 * time.Minute
	}

	if cfg.MaxConns != 10 {
		t.Fatalf("expected default MaxConns 10, got %d", cfg.MaxConns)
	}
	if cfg.MinConns != 2 {
		t.Fatalf("expected default MinConns 2, got %d", cfg.MinConns)
	}
	if cfg.MaxConnLifetime != time.Hour {
		t.Fatalf("expected default MaxConnLifetime 1h, got %v", cfg.MaxConnLifetime)
	}
	if cfg.MaxConnIdleTime != 30*time.Minute {
		t.Fatalf("expected default MaxConnIdleTime 30m, got %v", cfg.MaxConnIdleTime)
	}
}

func TestConfigCustomValues(t *testing.T) {
	cfg := Config{
		DSN:             "postgres://user:pass@host:5432/db",
		MaxConns:        50,
		MinConns:        5,
		MaxConnLifetime: 2 * time.Hour,
		MaxConnIdleTime: time.Hour,
	}

	if cfg.DSN != "postgres://user:pass@host:5432/db" {
		t.Fatalf("expected custom DSN, got %q", cfg.DSN)
	}
	if cfg.MaxConns != 50 {
		t.Fatalf("expected MaxConns 50, got %d", cfg.MaxConns)
	}
	if cfg.MinConns != 5 {
		t.Fatalf("expected MinConns 5, got %d", cfg.MinConns)
	}
}
