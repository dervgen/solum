package worktree_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dervgen/solum/core/gitx"
	"github.com/dervgen/solum/core/worktree"
)

func initTestRepo(t *testing.T) string {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	mustGit := func(args ...string) {
		t.Helper()
		if _, err := gitx.Run(ctx, gitx.Options{
			Dir: dir,
			ExtraEnv: []string{
				"GIT_AUTHOR_NAME=Test",
				"GIT_AUTHOR_EMAIL=test@example.com",
				"GIT_COMMITTER_NAME=Test",
				"GIT_COMMITTER_EMAIL=test@example.com",
			},
		}, args...); err != nil {
			t.Fatalf("git %v failed: %v", args, err)
		}
	}
	mustGit("init", "-b", "main")
	if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("hello\n"), 0o600); err != nil {
		t.Fatalf("write README: %v", err)
	}
	mustGit("add", "README.md")
	mustGit("commit", "-m", "initial")
	return dir
}

func TestWorktreeLifecycleAndDirtyGuard(t *testing.T) {
	ctx := context.Background()
	repoDir := initTestRepo(t)
	wtDir := filepath.Join(t.TempDir(), "wt-job-1")

	h, err := worktree.Create(ctx, worktree.Spec{
		RepoDir:   repoDir,
		TargetDir: wtDir,
		Branch:    "job/test-1",
		BaseRef:   "main",
	})
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}
	if h.CommitSHA == "" || h.Branch != "job/test-1" {
		t.Fatalf("unexpected handle: %+v", h)
	}

	listed, err := worktree.List(ctx, repoDir)
	if err != nil {
		t.Fatalf("List failed: %v", err)
	}
	if len(listed) != 2 {
		t.Fatalf("expected 2 worktrees, got %d", len(listed))
	}

	rep, err := worktree.InspectDirty(ctx, wtDir)
	if err != nil {
		t.Fatalf("InspectDirty failed: %v", err)
	}
	if rep.Dirty {
		t.Fatalf("expected clean worktree, got %+v", rep)
	}

	// Mutate a tracked file and add an untracked file.
	if err := os.WriteFile(filepath.Join(wtDir, "README.md"), []byte("hello\nworld\n"), 0o600); err != nil {
		t.Fatalf("modify README: %v", err)
	}
	if err := os.WriteFile(filepath.Join(wtDir, "scratch.txt"), []byte("temp"), 0o600); err != nil {
		t.Fatalf("write scratch: %v", err)
	}

	rep, err = worktree.InspectDirty(ctx, wtDir)
	if err != nil {
		t.Fatalf("InspectDirty dirty failed: %v", err)
	}
	if !rep.Dirty || len(rep.ModifiedFiles) != 1 || len(rep.UntrackedFiles) != 1 {
		t.Fatalf("unexpected dirty report: %+v", rep)
	}

	patch, err := worktree.ExportPatch(ctx, wtDir)
	if err != nil {
		t.Fatalf("ExportPatch failed: %v", err)
	}
	if !strings.Contains(string(patch), "+world") {
		t.Fatalf("expected patch to contain +world, got %q", string(patch))
	}

	// Removing without force must fail closed.
	err = worktree.Remove(ctx, repoDir, wtDir, false)
	if !errors.Is(err, worktree.ErrDirtyWorktree) {
		t.Fatalf("expected ErrDirtyWorktree, got %v", err)
	}

	// Removing with force succeeds after salvage.
	if err := worktree.Remove(ctx, repoDir, wtDir, true); err != nil {
		t.Fatalf("force Remove failed: %v", err)
	}
}

func TestWorktreeRejectsUnsafeBranchOrRef(t *testing.T) {
	ctx := context.Background()
	repoDir := initTestRepo(t)
	_, err := worktree.Create(ctx, worktree.Spec{
		RepoDir:   repoDir,
		TargetDir: filepath.Join(t.TempDir(), "bad"),
		Branch:    "--upload-pack=evil",
	})
	if err == nil {
		t.Fatal("expected unsafe branch name to be rejected")
	}
	_, err = worktree.Create(ctx, worktree.Spec{
		RepoDir:   repoDir,
		TargetDir: filepath.Join(t.TempDir(), "bad-ref"),
		Branch:    "job/ok",
		BaseRef:   "-c",
	})
	if err == nil {
		t.Fatal("expected unsafe base ref to be rejected")
	}
}
