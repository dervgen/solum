// Package bwrap provides a business-neutral Linux bubblewrap argument builder
// for namespace isolation, top-level .git masking, and sanitized temporary mounts.
package bwrap

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const (
	devNullPath        = "/dev/null"
	emptyMaskTmpfsSize = "4096"
	gitEntryName       = ".git"
)

// BaseOptions configures common Linux bubblewrap namespace and mount isolation flags.
type BaseOptions struct {
	Hostname       string
	TmpfsSizeBytes string
	UnshareAll     bool
	UnshareNet     bool
	ClearEnv       bool
	OmitTmpfsSize  bool
}

// AppendTmpfsArgs appends [--size <sizeBytes>] --tmpfs <target> unless omitSize or sizeBytes == "".
func AppendTmpfsArgs(args []string, sizeBytes, target string, omitSize bool) []string {
	if omitSize || sizeBytes == "" {
		return append(args, "--tmpfs", target)
	}
	return append(args, "--size", sizeBytes, "--tmpfs", target)
}

// BaseIsolationArgs emits the baseline bubblewrap namespace, capability, /proc, /dev, and /tmp flags.
func BaseIsolationArgs(opts BaseOptions) []string {
	args := []string{"--die-with-parent"}
	if opts.ClearEnv {
		args = append(args, "--clearenv")
	}
	if opts.UnshareAll {
		args = append(args, "--unshare-all")
		if strings.TrimSpace(opts.Hostname) != "" {
			args = append(args, "--hostname", strings.TrimSpace(opts.Hostname))
		}
		args = append(args, "--cap-drop", "ALL", "--new-session")
	} else {
		args = append(args, "--cap-drop", "ALL", "--unshare-pid", "--unshare-ipc", "--unshare-uts")
		if opts.UnshareNet {
			args = append(args, "--unshare-net")
		}
		args = append(args, "--new-session")
	}
	args = append(args, "--proc", "/proc", "--dev", "/dev")
	args = AppendTmpfsArgs(args, opts.TmpfsSizeBytes, "/tmp", opts.OmitTmpfsSize)
	return args
}

func joinSandboxTarget(mountTarget, name string) string {
	if strings.Contains(mountTarget, `\`) {
		return filepath.Join(mountTarget, name)
	}
	return mountTarget + "/" + name
}

// AppendTopLevelGitMask masks top-level .git entries (case-insensitively) under mountTarget.
// Pointer files and symlinks are always masked with /dev/null; directories are masked with
// an isolated empty tmpfs (optionally projecting read-only HEAD and objects/ when enabled).
func AppendTopLevelGitMask(args []string, hostRoot, mountTarget string, readOnly, projectReadOnlyHeadObjects, omitTmpfsSize bool) ([]string, error) {
	if _, statErr := os.Stat(hostRoot); statErr != nil {
		if !readOnly {
			args = AppendMaskFileArgs(args, "", joinSandboxTarget(mountTarget, gitEntryName))
		}
		return args, nil
	}
	entries, readErr := os.ReadDir(hostRoot)
	if readErr != nil {
		return nil, fmt.Errorf("read root %q for sandbox .git isolation: %w", hostRoot, readErr)
	}
	foundTopGit := false
	for _, entry := range entries {
		if !strings.EqualFold(entry.Name(), gitEntryName) {
			continue
		}
		foundTopGit = true
		entryHostPath := filepath.Join(hostRoot, entry.Name())
		entryTarget := joinSandboxTarget(mountTarget, entry.Name())
		if entry.Type()&os.ModeSymlink != 0 || !entry.IsDir() {
			args = AppendMaskFileArgs(args, "", entryTarget)
			continue
		}
		args = AppendMaskDirArgs(args, entryTarget, omitTmpfsSize)
		if projectReadOnlyHeadObjects {
			for _, sub := range []string{"HEAD", "objects"} {
				subHost := filepath.Join(entryHostPath, sub)
				info, lErr := os.Lstat(subHost)
				if lErr != nil || info.Mode()&os.ModeSymlink != 0 {
					continue
				}
				args = append(args, "--ro-bind-try", subHost, joinSandboxTarget(entryTarget, sub))
			}
		}
	}
	if !foundTopGit && !readOnly {
		args = AppendMaskDirArgs(args, joinSandboxTarget(mountTarget, gitEntryName), omitTmpfsSize)
	}
	return args, nil
}

// CreateSanitizedTempDir creates a mode-0700 host temporary directory for safe read-only
// projections (such as token-stripped config files). Caller must os.RemoveAll on exit.
func CreateSanitizedTempDir(prefix string) (string, error) {
	p := strings.TrimSpace(prefix)
	if p == "" {
		p = "solum-sandbox-sanitized-"
	}
	dir, err := os.MkdirTemp("", p+"*")
	if err != nil {
		return "", err
	}
	if chErr := os.Chmod(dir, 0o700); chErr != nil { //nolint:gosec // G302: directories require execute bit (0700) for owner traversal
		_ = os.RemoveAll(dir)
		return "", chErr
	}
	return dir, nil
}
