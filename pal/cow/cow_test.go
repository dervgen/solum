package cow

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCowSmoke(t *testing.T) {
	// ProbeBwrapOverlay must never panic regardless of host kernel / bwrap presence.
	_, _ = ProbeBwrapOverlay(t.TempDir())

	src := filepath.Join(t.TempDir(), "src.bin")
	if err := os.WriteFile(src, []byte("hello"), 0o600); err != nil {
		t.Fatalf("write src: %v", err)
	}
	// CloneFileReflink may fail on tmpfs/non-CoW filesystems; verify clean error or success.
	dst := filepath.Join(t.TempDir(), "dst.bin")
	if err := CloneFileReflink(src, dst, 0o600); err == nil {
		got, rErr := os.ReadFile(dst)
		if rErr != nil || string(got) != "hello" {
			t.Fatalf("unexpected cloned contents: %q err=%v", string(got), rErr)
		}
	}
}
