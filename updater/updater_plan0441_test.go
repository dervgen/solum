package updater

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestPendingVerificationCrashLoopRollbackAndConfirmation(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	target := filepath.Join(dir, "worker")
	backup := target + ".old"
	if err := os.WriteFile(target, []byte("new-bad-binary"), 0o600); err != nil {
		t.Fatalf("write target: %v", err)
	}
	if err := os.WriteFile(backup, []byte("old-good-binary"), 0o600); err != nil {
		t.Fatalf("write backup: %v", err)
	}

	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	initState := UpdateState{
		Phase:          statePendingVerify,
		FromVersion:    "1.0.0",
		ToVersion:      "1.1.0",
		BackupPath:     backup,
		StartedAt:      now,
		VerifyDeadline: now.Add(5 * time.Minute),
	}
	if err := SaveUpdateState(dir, initState); err != nil {
		t.Fatalf("SaveUpdateState: %v", err)
	}

	// Boot 1 and 2 increment CrashCount without rolling back yet.
	for want := 1; want <= 2; want++ {
		rolled, st, err := RecordPendingStartup(dir, target, now.Add(time.Duration(want)*time.Second))
		if err != nil {
			t.Fatalf("boot %d error: %v", want, err)
		}
		if rolled || st.CrashCount != want {
			t.Fatalf("boot %d: rolled=%v crashCount=%d, want false/%d", want, rolled, st.CrashCount, want)
		}
	}

	// Boot 3 hits maxVerifyCrashCount=3 -> automatic rollback + blacklist.
	rolled, st, err := RecordPendingStartup(dir, target, now.Add(10*time.Second))
	if err != nil {
		t.Fatalf("boot 3 error: %v", err)
	}
	if !rolled || st.Phase != stateRolledBack || !st.IsFailedVersion("1.1.0") {
		t.Fatalf("expected rollback + failed version blacklist, got rolled=%v state=%+v", rolled, st)
	}
	gotBin, err := os.ReadFile(target)
	if err != nil || string(gotBin) != "old-good-binary" {
		t.Fatalf("expected target restored from backup, got %q err=%v", string(gotBin), err)
	}

	// ConfirmPendingVerification promotes after updateStabilityDuration.
	dir2 := t.TempDir()
	backup2 := filepath.Join(dir2, "worker.old")
	if err := os.WriteFile(backup2, []byte("old"), 0o600); err != nil {
		t.Fatalf("write backup2: %v", err)
	}
	if err := SaveUpdateState(dir2, UpdateState{
		Phase:      statePendingVerify,
		ToVersion:  "1.2.0",
		BackupPath: backup2,
		StartedAt:  now,
	}); err != nil {
		t.Fatalf("save dir2: %v", err)
	}
	stEarly, err := ConfirmPendingVerification(dir2, now.Add(10*time.Second))
	if err != nil || stEarly.Phase != statePendingVerify {
		t.Fatalf("expected early confirm to stay pending_verify, got %+v err=%v", stEarly, err)
	}
	stDone, err := ConfirmPendingVerification(dir2, now.Add(2*time.Minute))
	if err != nil || stDone.Phase != "verified" || stDone.LastGoodVersion != "1.2.0" {
		t.Fatalf("expected verified state after stability window, got %+v err=%v", stDone, err)
	}
}

func TestVerifyFileSHA256DetectsTOCTOUTampering(t *testing.T) {
	t.Parallel()

	p := filepath.Join(t.TempDir(), "staged.bin")
	if err := os.WriteFile(p, []byte("tampered"), 0o600); err != nil {
		t.Fatalf("write staged: %v", err)
	}
	if err := verifyFileSHA256(p, "0000000000000000000000000000000000000000000000000000000000000000"); err == nil {
		t.Fatal("expected verifyFileSHA256 to reject tampered staged binary")
	}
}
