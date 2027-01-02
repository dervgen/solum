package bwrap

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
)

// DefaultMaxOverlayMasks bounds the number of bubblewrap overlay mount masks per root.
const DefaultMaxOverlayMasks = 256

// MaskWalkOptions configures generic os.OpenRoot-confined overlay mask collection
// for nested .git metadata and caller-classified sensitive paths.
type MaskWalkOptions struct {
	// ShouldMask reports whether a non-symlink relative path (directories end with "/")
	// should be masked inside the sandbox. When nil, only nested .git entries are masked
	// (if MaskNestedGit is true).
	ShouldMask func(relPath string, isDir bool) bool
	// ProjectFile optionally returns an alternative host file path (such as a sanitized
	// regular file) to bind read-only instead of /dev/null for a masked regular file.
	// Returning "" falls back to /dev/null.
	ProjectFile func(root *os.Root, relPath string, maskIndex int) (string, error)
	// MaxMasks caps total emitted overlay masks (defaults to DefaultMaxOverlayMasks when <= 0).
	MaxMasks int
	// MaskNestedGit masks nested .git directories (empty tmpfs) and files (/dev/null)
	// below the top level so .git/config and host worktree pointers are never exposed.
	MaskNestedGit bool
	// OmitTmpfsSize omits "--size 4096" before "--tmpfs" for bubblewrap < 0.7.0 compatibility.
	OmitTmpfsSize bool
}

// AppendMaskDirArgs appends a 4096-byte (or unsized when omitTmpfsSize is true)
// empty tmpfs overlay hiding target inside the sandbox.
func AppendMaskDirArgs(args []string, target string, omitTmpfsSize bool) []string {
	return AppendTmpfsArgs(args, emptyMaskTmpfsSize, target, omitTmpfsSize)
}

// AppendMaskFileArgs appends a read-only bind overlay hiding target behind hostSrc
// (defaulting to /dev/null when hostSrc is empty).
func AppendMaskFileArgs(args []string, hostSrc, target string) []string {
	src := strings.TrimSpace(hostSrc)
	if src == "" {
		src = devNullPath
	}
	return append(args, "--ro-bind", src, target)
}

func isNestedGitPath(relPath string) bool {
	for _, seg := range strings.Split(relPath, "/") {
		if strings.EqualFold(seg, gitEntryName) {
			return true
		}
	}
	return false
}

// CollectMaskArgs walks hostRoot through os.OpenRoot and emits bubblewrap overlay
// arguments under mountTarget for nested .git metadata (when opts.MaskNestedGit is true)
// and any path matched by opts.ShouldMask.
//
// Top-level .git is skipped because callers isolate it via AppendTopLevelGitMask.
// Symlinks are never bind-mounted. Fails closed on unreadable paths or when MaxMasks is exceeded.
func CollectMaskArgs(hostRoot, mountTarget string, opts MaskWalkOptions) ([]string, error) {
	maxMasks := opts.MaxMasks
	if maxMasks <= 0 {
		maxMasks = DefaultMaxOverlayMasks
	}
	root, err := os.OpenRoot(hostRoot)
	if err != nil {
		return nil, fmt.Errorf("bwrap: open root %q for overlay masking: %w", hostRoot, err)
	}
	defer root.Close()

	var maskArgs []string
	count := 0
	walkErr := fs.WalkDir(root.FS(), ".", func(p string, d fs.DirEntry, wErr error) error {
		if wErr != nil {
			if errors.Is(wErr, os.ErrNotExist) {
				return nil
			}
			return fmt.Errorf("bwrap: scan path %q for overlay masking: %w", p, wErr)
		}
		if p == "." {
			return nil
		}
		// Top-level .git (case-insensitive) is isolated by AppendTopLevelGitMask.
		if strings.EqualFold(p, gitEntryName) {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		// Never bind-mount symlinks because bwrap follows symlinks in the mount namespace.
		// If a symlink matches a masked sensitive path (nested .git or ShouldMask), fail closed
		// instead of silently leaving a sensitive path unmasked inside the sandbox.
		if d.Type()&os.ModeSymlink != 0 {
			if (opts.MaskNestedGit && isNestedGitPath(p)) ||
				(opts.ShouldMask != nil && (opts.ShouldMask(p, false) || opts.ShouldMask(p+"/", true))) {
				return fmt.Errorf("bwrap: sensitive masked path %q is a symlink (fail-closed)", p)
			}
			return nil
		}
		if opts.MaskNestedGit && isNestedGitPath(p) {
			if count >= maxMasks {
				return fmt.Errorf("bwrap: root exceeds %d overlay mount masks", maxMasks)
			}
			target := joinSandboxTarget(mountTarget, p)
			if d.IsDir() {
				maskArgs = AppendMaskDirArgs(maskArgs, target, opts.OmitTmpfsSize)
				count++
				return fs.SkipDir
			}
			maskArgs = AppendMaskFileArgs(maskArgs, "", target)
			count++
			return nil
		}
		if opts.ShouldMask == nil {
			return nil
		}
		checkPath := p
		if d.IsDir() {
			checkPath = p + "/"
		}
		if !opts.ShouldMask(checkPath, d.IsDir()) {
			return nil
		}
		if count >= maxMasks {
			return fmt.Errorf("bwrap: root exceeds %d overlay mount masks", maxMasks)
		}
		target := joinSandboxTarget(mountTarget, p)
		if d.IsDir() {
			maskArgs = AppendMaskDirArgs(maskArgs, target, opts.OmitTmpfsSize)
			count++
			return fs.SkipDir
		}
		if d.Type().IsRegular() {
			bindSrc := ""
			if opts.ProjectFile != nil {
				projected, pErr := opts.ProjectFile(root, p, count)
				if pErr != nil {
					return fmt.Errorf("bwrap: project masked file %q: %w", p, pErr)
				}
				bindSrc = projected
			}
			maskArgs = AppendMaskFileArgs(maskArgs, bindSrc, target)
			count++
		}
		return nil
	})
	if walkErr != nil {
		return nil, walkErr
	}
	return maskArgs, nil
}
