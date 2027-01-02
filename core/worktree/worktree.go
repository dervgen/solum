// Package worktree provides hardened Git worktree lifecycle management built on core/gitx.
// Every Git invocation inherits core.hooksPath=/dev/null and protocol hardening from gitx.
package worktree

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/dervgen/solum/core/gitx"
)

// ErrDirtyWorktree is returned when removing a worktree with uncommitted changes without Force.
var ErrDirtyWorktree = errors.New("worktree: refusing to remove dirty worktree without force")

// Spec describes a requested Git worktree creation.
type Spec struct {
	RepoDir   string
	TargetDir string
	Branch    string
	BaseRef   string
	Detach    bool
}

// Handle represents a created or discovered Git worktree.
type Handle struct {
	CreatedAt time.Time `json:"created_at"`
	Path      string    `json:"path"`
	Branch    string    `json:"branch,omitempty"`
	CommitSHA string    `json:"commit_sha,omitempty"`
	Bare      bool      `json:"bare,omitempty"`
	Detached  bool      `json:"detached,omitempty"`
}

// DirtyReport summarizes uncommitted working-tree state for salvage-before-reap checks.
type DirtyReport struct {
	ModifiedFiles  []string `json:"modified_files,omitempty"`
	UntrackedFiles []string `json:"untracked_files,omitempty"`
	StagedFiles    []string `json:"staged_files,omitempty"`
	Dirty          bool     `json:"dirty"`
}

// Create provisions a new Git worktree at spec.TargetDir using hardened gitx defaults.
func Create(ctx context.Context, spec Spec) (Handle, error) {
	if strings.TrimSpace(spec.RepoDir) == "" {
		return Handle{}, errors.New("worktree: repo dir is required")
	}
	if strings.TrimSpace(spec.TargetDir) == "" {
		return Handle{}, errors.New("worktree: target dir is required")
	}
	if strings.HasPrefix(strings.TrimSpace(spec.TargetDir), "-") {
		return Handle{}, fmt.Errorf("worktree: invalid target dir %q", spec.TargetDir)
	}
	if spec.BaseRef != "" && !gitx.IsSafeRef(spec.BaseRef) {
		return Handle{}, fmt.Errorf("worktree: invalid base ref %q", spec.BaseRef)
	}
	if !spec.Detach {
		if !gitx.IsSafeBranchName(spec.Branch) {
			return Handle{}, fmt.Errorf("worktree: invalid branch name %q", spec.Branch)
		}
	}

	if err := os.MkdirAll(filepath.Dir(spec.TargetDir), 0o750); err != nil {
		return Handle{}, fmt.Errorf("worktree: create parent dir: %w", err)
	}

	args := []string{"worktree", "add"}
	if spec.Detach {
		args = append(args, "--detach", "--", spec.TargetDir)
		if spec.BaseRef != "" {
			args = append(args, spec.BaseRef)
		}
	} else {
		args = append(args, "-b", spec.Branch, "--", spec.TargetDir)
		if spec.BaseRef != "" {
			args = append(args, spec.BaseRef)
		}
	}

	if _, err := gitx.Run(ctx, gitx.Options{Dir: spec.RepoDir}, args...); err != nil {
		return Handle{}, fmt.Errorf("worktree: add failed: %w", err)
	}

	shaRes, err := gitx.Run(ctx, gitx.Options{Dir: spec.TargetDir}, "rev-parse", "HEAD")
	if err != nil {
		return Handle{}, fmt.Errorf("worktree: rev-parse HEAD failed: %w", err)
	}

	return Handle{
		CreatedAt: time.Now().UTC(),
		Path:      spec.TargetDir,
		Branch:    spec.Branch,
		CommitSHA: strings.TrimSpace(shaRes.Stdout),
		Detached:  spec.Detach,
	}, nil
}

// InspectDirty reports whether a worktree contains staged, modified, or untracked changes.
func InspectDirty(ctx context.Context, worktreeDir string) (DirtyReport, error) {
	if strings.TrimSpace(worktreeDir) == "" {
		return DirtyReport{}, errors.New("worktree: worktree dir is required")
	}
	res, err := gitx.Run(ctx, gitx.Options{Dir: worktreeDir}, "status", "--porcelain=v1")
	if err != nil {
		return DirtyReport{}, fmt.Errorf("worktree: status failed: %w", err)
	}
	var report DirtyReport
	for _, line := range strings.Split(res.Stdout, "\n") {
		if len(line) < 4 {
			continue
		}
		x := line[0]
		y := line[1]
		file := strings.TrimSpace(line[3:])
		switch {
		case x == '?' && y == '?':
			report.UntrackedFiles = append(report.UntrackedFiles, file)
		default:
			if x != ' ' {
				report.StagedFiles = append(report.StagedFiles, file)
			}
			if y != ' ' {
				report.ModifiedFiles = append(report.ModifiedFiles, file)
			}
		}
	}
	report.Dirty = len(report.ModifiedFiles) > 0 || len(report.UntrackedFiles) > 0 || len(report.StagedFiles) > 0
	return report, nil
}

// ExportPatch returns the unified diff against HEAD for salvage-before-reap archival.
func ExportPatch(ctx context.Context, worktreeDir string) ([]byte, error) {
	if strings.TrimSpace(worktreeDir) == "" {
		return nil, errors.New("worktree: worktree dir is required")
	}
	res, err := gitx.Run(ctx, gitx.Options{Dir: worktreeDir, StdoutLimit: 16 << 20}, "diff", "--no-ext-diff", "HEAD")
	if err != nil {
		return nil, fmt.Errorf("worktree: export patch failed: %w", err)
	}
	return []byte(res.Stdout), nil
}

// Remove deletes a managed worktree. When force is false, dirty worktrees fail closed with ErrDirtyWorktree.
func Remove(ctx context.Context, repoDir, worktreeDir string, force bool) error {
	if strings.TrimSpace(repoDir) == "" || strings.TrimSpace(worktreeDir) == "" {
		return errors.New("worktree: repo dir and worktree dir are required")
	}
	if strings.HasPrefix(strings.TrimSpace(worktreeDir), "-") {
		return fmt.Errorf("worktree: invalid worktree dir %q", worktreeDir)
	}
	if !force {
		report, err := InspectDirty(ctx, worktreeDir)
		if err != nil {
			return err
		}
		if report.Dirty {
			return ErrDirtyWorktree
		}
	}
	args := []string{"worktree", "remove"}
	if force {
		args = append(args, "--force")
	}
	args = append(args, "--", worktreeDir)
	if _, err := gitx.Run(ctx, gitx.Options{Dir: repoDir}, args...); err != nil {
		return fmt.Errorf("worktree: remove failed: %w", err)
	}
	if _, err := gitx.Run(ctx, gitx.Options{Dir: repoDir}, "worktree", "prune"); err != nil {
		return fmt.Errorf("worktree: prune failed: %w", err)
	}
	return nil
}

// List enumerates all registered worktrees for repoDir.
func List(ctx context.Context, repoDir string) ([]Handle, error) {
	if strings.TrimSpace(repoDir) == "" {
		return nil, errors.New("worktree: repo dir is required")
	}
	res, err := gitx.Run(ctx, gitx.Options{Dir: repoDir}, "worktree", "list", "--porcelain")
	if err != nil {
		return nil, fmt.Errorf("worktree: list failed: %w", err)
	}
	var out []Handle
	var cur *Handle
	flush := func() {
		if cur != nil && cur.Path != "" {
			out = append(out, *cur)
		}
		cur = nil
	}
	for _, raw := range strings.Split(res.Stdout, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			flush()
			continue
		}
		switch {
		case strings.HasPrefix(line, "worktree "):
			flush()
			cur = &Handle{Path: strings.TrimPrefix(line, "worktree ")}
		case cur == nil:
			continue
		case strings.HasPrefix(line, "HEAD "):
			cur.CommitSHA = strings.TrimPrefix(line, "HEAD ")
		case strings.HasPrefix(line, "branch "):
			ref := strings.TrimPrefix(line, "branch ")
			cur.Branch = strings.TrimPrefix(ref, "refs/heads/")
		case line == "bare":
			cur.Bare = true
		case line == "detached":
			cur.Detached = true
		}
	}
	flush()
	return out, nil
}
