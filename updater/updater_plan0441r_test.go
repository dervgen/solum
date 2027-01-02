package updater

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestPendingVerification_FreshDirNoOpMissingBackupFailsClosedAndPreservesRmErr(t *testing.T) {
	t.Parallel()

	// 1. Fresh non-existent stateDir must be a clean no-op (not ENOENT).
	missingDir := filepath.Join(t.TempDir(), "does-not-exist")
	rolledBack, _, err := RecordPendingStartup(missingDir, "/tmp/bin", time.Now())
	if err != nil || rolledBack {
		t.Fatalf("expected clean no-op on missing stateDir, got rolledBack=%v err=%v", rolledBack, err)
	}
	if _, err := ConfirmPendingVerification(missingDir, time.Now()); err != nil {
		t.Fatalf("expected clean no-op ConfirmPendingVerification on missing stateDir, got %v", err)
	}

	// 2. Missing BackupPath / targetPath must fail closed (rolledBack=false, err!=nil).
	dir2 := t.TempDir()
	now := time.Now().UTC()
	st := UpdateState{
		Phase:          statePendingVerify,
		ToVersion:      "2.0.0",
		StartedAt:      now.Add(-10 * time.Minute),
		VerifyDeadline: now.Add(-1 * time.Minute), // expired
	}
	if err := SaveUpdateState(dir2, st); err != nil {
		t.Fatalf("SaveUpdateState: %v", err)
	}
	rolledBack, _, err = RecordPendingStartup(dir2, "", now)
	if err == nil || rolledBack {
		t.Fatalf("expected fail-closed error without backup/target path, got rolledBack=%v err=%v", rolledBack, err)
	}

	// 3. ConfirmPendingVerification preserves rmErr in LastError when backup cleanup fails.
	dir3 := t.TempDir()
	nonEmptyDir := filepath.Join(dir3, "unremovable-backup-dir")
	if err := os.MkdirAll(nonEmptyDir, 0o750); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(nonEmptyDir, "child"), []byte("x"), 0o600); err != nil {
		t.Fatalf("write child: %v", err)
	}
	st3 := UpdateState{
		Phase:      statePendingVerify,
		ToVersion:  "2.1.0",
		BackupPath: nonEmptyDir,
		StartedAt:  now.Add(-2 * time.Minute),
	}
	if err := SaveUpdateState(dir3, st3); err != nil {
		t.Fatalf("SaveUpdateState dir3: %v", err)
	}
	confirmed, err := ConfirmPendingVerification(dir3, now)
	if err != nil {
		t.Fatalf("ConfirmPendingVerification: %v", err)
	}
	if confirmed.LastError == "" {
		t.Fatal("expected backup removal error to be preserved in LastError, got empty string")
	}
}
