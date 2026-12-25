//go:build e2e

package postgres

import (
	"context"
	"os"
	"testing"
)

const defaultE2EDSN = "postgres://postgres:postgres@localhost:5432/cloudbase_test?sslmode=disable"

func getE2EDSN() string {
	if dsn := os.Getenv("TEST_POSTGRES_DSN"); dsn != "" {
		return dsn
	}
	if dsn := os.Getenv("DATABASE_URL"); dsn != "" {
		return dsn
	}
	return defaultE2EDSN
}

func TestE2E_Postgres_NewPool(t *testing.T) {
	ctx := context.Background()
	pool, err := NewPool(ctx, Config{DSN: getE2EDSN()})
	if err != nil {
		t.Fatalf("NewPool failed: %v", err)
	}
	defer pool.Close()

	// Verify pool is live with a simple query.
	var result int
	err = pool.QueryRow(ctx, "SELECT 1").Scan(&result)
	if err != nil {
		t.Fatalf("query failed: %v", err)
	}
	if result != 1 {
		t.Fatalf("expected 1, got %d", result)
	}
}

func TestE2E_Postgres_HealthCheck(t *testing.T) {
	ctx := context.Background()
	pool, err := NewPool(ctx, Config{DSN: getE2EDSN()})
	if err != nil {
		t.Fatalf("NewPool failed: %v", err)
	}
	defer pool.Close()

	if err := HealthCheck(ctx, pool); err != nil {
		t.Fatalf("HealthCheck failed: %v", err)
	}
}
