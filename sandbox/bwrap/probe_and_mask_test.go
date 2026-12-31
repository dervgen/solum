package bwrap

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

func TestSupportsTmpfsSizeCachedPerCanonicalPath(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell stub test")
	}

	dir := t.TempDir()
	countWith := filepath.Join(dir, "count-with")
	binWith := filepath.Join(dir, "fake-bwrap-with-size")
	scriptWith := "#!/bin/sh\necho x >> '" + countWith + "'\necho 'usage: bwrap --size BYTES --tmpfs DEST'\n"
	if err := os.WriteFile(binWith, []byte(scriptWith), 0o700); err != nil {
		t.Fatalf("write fake bwrap with size: %v", err)
	}
	symWith := filepath.Join(dir, "fake-bwrap-with-size-link")
	if err := os.Symlink(binWith, symWith); err != nil {
		t.Fatalf("symlink fake bwrap: %v", err)
	}

	countWithout := filepath.Join(dir, "count-without")
	binWithout := filepath.Join(dir, "fake-bwrap-no-size")
	scriptWithout := "#!/bin/sh\necho x >> '" + countWithout + "'\necho 'usage: bwrap --tmpfs DEST'\n"
	if err := os.WriteFile(binWithout, []byte(scriptWithout), 0o700); err != nil {
		t.Fatalf("write fake bwrap without size: %v", err)
	}

	// Pre-canceled context must fail closed without populating cache.
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if SupportsTmpfsSizeContext(canceledCtx, binWith) {
		t.Fatal("expected pre-canceled probe to return false")
	}
	if _, err := os.Stat(countWith); err == nil {
		t.Fatal("expected pre-canceled probe not to execute binary")
	}

	if !SupportsTmpfsSize(binWith) {
		t.Fatal("expected binWith to report --size support")
	}
	if !SupportsTmpfsSize(symWith) {
		t.Fatal("expected symlink to binWith to reuse cached --size support")
	}
	if SupportsTmpfsSize(binWithout) {
		t.Fatal("expected binWithout to report no --size support")
	}

	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if !SupportsTmpfsSize(binWith) || !SupportsTmpfsSize(symWith) {
				t.Errorf("concurrent cached probe for binWith returned false")
			}
			if SupportsTmpfsSize(binWithout) {
				t.Errorf("concurrent cached probe for binWithout returned true")
			}
		}()
	}
	wg.Wait()

	for name, counterPath := range map[string]string{
		"binWith":    countWith,
		"binWithout": countWithout,
	} {
		raw, err := os.ReadFile(counterPath)
		if err != nil {
			t.Fatalf("read %s invocation counter: %v", name, err)
		}
		lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
		if len(lines) != 1 {
			t.Fatalf("expected %s probed once via sync.Map cache, got %d invocations", name, len(lines))
		}
	}
}

func TestCollectMaskArgsNestedGitProjectionAndCap(t *testing.T) {
	wsDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(wsDir, ".git"), 0o755); err != nil {
		t.Fatalf("mkdir top .git: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(wsDir, "subrepo", ".git"), 0o755); err != nil {
		t.Fatalf("mkdir nested .git dir: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(wsDir, "nested-wt"), 0o755); err != nil {
		t.Fatalf("mkdir nested-wt: %v", err)
	}
	if err := os.WriteFile(filepath.Join(wsDir, "nested-wt", ".git"), []byte("gitdir: /host/secret\n"), 0o600); err != nil {
		t.Fatalf("write nested .git file: %v", err)
	}
	if err := os.WriteFile(filepath.Join(wsDir, ".env"), []byte("SECRET=1\n"), 0o600); err != nil {
		t.Fatalf("write .env: %v", err)
	}
	if err := os.WriteFile(filepath.Join(wsDir, ".npmrc"), []byte("//reg/:_authToken=secret\nnode-linker=hoisted\n"), 0o600); err != nil {
		t.Fatalf("write .npmrc: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(wsDir, "secrets-dir"), 0o755); err != nil {
		t.Fatalf("mkdir secrets-dir: %v", err)
	}
	projectedNpmrc := filepath.Join(t.TempDir(), "sanitized-npmrc")
	if err := os.WriteFile(projectedNpmrc, []byte("node-linker=hoisted\n"), 0o600); err != nil {
		t.Fatalf("write projected npmrc: %v", err)
	}

	args, err := CollectMaskArgs(wsDir, "/work", MaskWalkOptions{
		MaskNestedGit: true,
		ShouldMask: func(relPath string, isDir bool) bool {
			return relPath == ".env" || relPath == ".npmrc" || (isDir && relPath == "secrets-dir/")
		},
		ProjectFile: func(_ *os.Root, relPath string, _ int) (string, error) {
			if relPath == ".npmrc" {
				return projectedNpmrc, nil
			}
			return "", nil
		},
	})
	if err != nil {
		t.Fatalf("CollectMaskArgs failed: %v", err)
	}
	joined := strings.Join(args, " ")
	for _, want := range []string{
		"--size 4096 --tmpfs /work/subrepo/.git",
		"--ro-bind /dev/null /work/nested-wt/.git",
		"--ro-bind /dev/null /work/.env",
		"--ro-bind " + projectedNpmrc + " /work/.npmrc",
		"--size 4096 --tmpfs /work/secrets-dir",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing %q in mask args: %s", want, joined)
		}
	}
	// Top-level .git must be skipped (handled by AppendTopLevelGitMask).
	if strings.Contains(joined, "/work/.git ") || strings.HasSuffix(joined, "/work/.git") {
		t.Errorf("top-level .git must be skipped by CollectMaskArgs, got: %s", joined)
	}

	// OmitTmpfsSize drops --size 4096 for bubblewrap < 0.7.0 compatibility.
	argsNoSize, err := CollectMaskArgs(wsDir, "/work", MaskWalkOptions{
		MaskNestedGit: true,
		OmitTmpfsSize: true,
	})
	if err != nil {
		t.Fatalf("CollectMaskArgs(OmitTmpfsSize=true): %v", err)
	}
	joinedNoSize := strings.Join(argsNoSize, " ")
	if strings.Contains(joinedNoSize, "--size") || !strings.Contains(joinedNoSize, "--tmpfs /work/subrepo/.git") {
		t.Errorf("expected unsized tmpfs mask, got: %s", joinedNoSize)
	}

	// Exceeding MaxMasks fails closed.
	if _, err := CollectMaskArgs(wsDir, "/work", MaskWalkOptions{
		MaskNestedGit: true,
		MaxMasks:      1,
	}); err == nil {
		t.Fatal("expected error when exceeding MaxMasks")
	}
}
