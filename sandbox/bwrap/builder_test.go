package bwrap

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestBaseIsolationArgsAndGitMask(t *testing.T) {
	args := BaseIsolationArgs(BaseOptions{
		UnshareAll:     true,
		ClearEnv:       true,
		Hostname:       "sandbox",
		TmpfsSizeBytes: "67108864",
	})
	for _, want := range []string{"--die-with-parent", "--clearenv", "--unshare-all", "--hostname", "sandbox", "--cap-drop", "ALL", "--tmpfs", "/tmp"} {
		if !slices.Contains(args, want) {
			t.Fatalf("missing %q in %v", want, args)
		}
	}

	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, ".git", "objects"), 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, ".git", "HEAD"), []byte("ref: refs/heads/main\n"), 0o600); err != nil {
		t.Fatalf("write HEAD: %v", err)
	}

	masked, err := AppendTopLevelGitMask(nil, root, "/work", false, true, false)
	if err != nil {
		t.Fatalf("AppendTopLevelGitMask: %v", err)
	}
	if !slices.Contains(masked, "/work/.git") || !slices.Contains(masked, "/work/.git/HEAD") {
		t.Fatalf("unexpected git mask args: %v", masked)
	}

	sanitized, err := CreateSanitizedTempDir("solum-test-")
	if err != nil {
		t.Fatalf("CreateSanitizedTempDir: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sanitized) })
}
