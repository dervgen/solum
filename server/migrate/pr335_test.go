package migrate_test

import (
	"testing"
	"time"

	"github.com/dervgen/solum/server/migrate"
)

func TestResolveLockTimeout(t *testing.T) {
	if got := migrate.ResolveLockTimeout(0); got != migrate.DefaultLockTimeout {
		t.Fatalf("ResolveLockTimeout(0) = %v, want %v", got, migrate.DefaultLockTimeout)
	}
	if got := migrate.ResolveLockTimeout(5 * time.Second); got != 5*time.Second {
		t.Fatalf("ResolveLockTimeout(5s) = %v, want 5s", got)
	}
	if got := migrate.ResolveLockTimeout(-1); got != 0 {
		t.Fatalf("ResolveLockTimeout(-1) = %v, want 0", got)
	}
}
