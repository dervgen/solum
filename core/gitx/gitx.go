// Package gitx provides hardened git subprocess execution, ref validation,
// and process-group cancellation for Go services and CLI agents.
package gitx

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strings"
	"time"
)

// DefaultWaitDelay bounds how long exec waits for pipes after process cancellation.
const DefaultWaitDelay = 3 * time.Second

var safeGitRefPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/^{}~-]*$`)

// IsSafeRef validates single git refs/revisions without permitting option injection or range operators.
func IsSafeRef(ref string) bool {
	if ref == "" || strings.HasPrefix(ref, "-") || strings.Contains(ref, "..") || strings.Contains(ref, "@{") {
		return false
	}
	return safeGitRefPattern.MatchString(ref)
}

var safeGitBranchPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]*$`)

// IsSafeBranchName validates git branch names using strict git check-ref-format rules
// (rejecting revision operators like ^~{}, double slashes, trailing slash/dot, .lock segments, and HEAD).
func IsSafeBranchName(name string) bool {
	if name == "" || name == "HEAD" || strings.HasPrefix(name, "-") || strings.HasPrefix(name, "/") || strings.HasSuffix(name, "/") {
		return false
	}
	if strings.Contains(name, "..") || strings.Contains(name, "//") || strings.Contains(name, "@{") || !safeGitBranchPattern.MatchString(name) {
		return false
	}
	for _, seg := range strings.Split(name, "/") {
		if seg == "" || seg == "." || strings.HasPrefix(seg, ".") || strings.HasSuffix(seg, ".") || strings.HasSuffix(seg, ".lock") {
			return false
		}
	}
	return true
}

// SafeBaseArgs returns git -c overrides that neutralize hook, fsmonitor, credential, ssh, diff.external, and pager execution vectors.
func SafeBaseArgs() []string {
	return []string{
		"-c", "core.hooksPath=/dev/null",
		"-c", "protocol.file.allow=never",
		"-c", "protocol.ext.allow=never",
		"-c", "core.fsmonitor=false",
		"-c", "core.sshCommand=/bin/false",
		"-c", "diff.external=",
		"-c", "core.attributesFile=/dev/null",
		"-c", "credential.helper=",
		"-c", "core.pager=cat",
	}
}

// MinimalEnv builds a hardened git environment blocking interactive prompts and host gitconfig files.
func MinimalEnv(extraEnv []string) []string {
	env := []string{
		"PATH=" + os.Getenv("PATH"),
		"GIT_TERMINAL_PROMPT=0",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
	}
	if runtime.GOOS == "windows" {
		for _, k := range []string{"SYSTEMROOT", "COMSPEC", "TEMP", "TMP"} {
			if v := os.Getenv(k); v != "" {
				env = append(env, k+"="+v)
			}
		}
	}
	return append(env, extraEnv...)
}

var protectedGitConfigKeys = map[string]bool{
	"core.hookspath":         true,
	"core.fsmonitor":         true,
	"core.sshcommand":        true,
	"core.attributesfile":    true,
	"core.pager":             true,
	"core.askpass":           true,
	"core.editor":            true,
	"core.gitproxy":          true,
	"diff.external":          true,
	"credential.helper":      true,
	"protocol.file.allow":    true,
	"protocol.ext.allow":     true,
	"protocol.allow":         true,
	"uploadpack.packobjects": true,
	"sequence.editor":        true,
}

var safeDefaultGitConfigKV = map[string]string{
	"core.hookspath":      "/dev/null",
	"protocol.file.allow": "never",
	"protocol.ext.allow":  "never",
	"core.fsmonitor":      "false",
	"core.sshcommand":     "/bin/false",
	"diff.external":       "",
	"core.attributesfile": "/dev/null",
	"credential.helper":   "",
	"core.pager":          "cat",
}

func isProtectedGitConfigKV(kv string, allowSafeDefault bool) bool {
	key, val, hasEq := strings.Cut(strings.TrimSpace(kv), "=")
	key = strings.ToLower(strings.TrimSpace(key))
	if key == "" {
		return false
	}
	if allowSafeDefault && hasEq {
		if want, ok := safeDefaultGitConfigKV[key]; ok && strings.TrimSpace(val) == want {
			return false
		}
	}
	if protectedGitConfigKeys[key] {
		return true
	}
	if strings.HasPrefix(key, "alias.") ||
		strings.HasPrefix(key, "filter.") ||
		strings.HasPrefix(key, "protocol.") ||
		strings.HasPrefix(key, "credential.") ||
		strings.HasPrefix(key, "include.") ||
		strings.HasPrefix(key, "includeif.") ||
		strings.HasPrefix(key, "gpg.") ||
		strings.HasPrefix(key, "diff.") ||
		strings.HasPrefix(key, "merge.") {
		return true
	}
	return false
}

var gitValueTakingFlags = map[string]bool{
	"-C":             true,
	"--git-dir":      true,
	"--work-tree":    true,
	"--namespace":    true,
	"--super-prefix": true,
	"--attr-source":  true,
	"--list-cmds":    true,
}

func validateGitConfigFlags(flagArgs []string, stopAtDoubleDash bool) error {
	for i := 0; i < len(flagArgs); i++ {
		arg := flagArgs[i]
		if stopAtDoubleDash && arg == "--" {
			break
		}
		if gitValueTakingFlags[arg] {
			if i+1 < len(flagArgs) && !strings.HasPrefix(flagArgs[i+1], "-") {
				i++
			}
			continue
		}
		switch {
		case arg == "--exec-path" || strings.HasPrefix(arg, "--exec-path="),
			arg == "--upload-pack" || strings.HasPrefix(arg, "--upload-pack="),
			arg == "--receive-pack" || strings.HasPrefix(arg, "--receive-pack="):
			return fmt.Errorf("gitx: refusing dangerous git flag %q", arg)
		case arg == "-c":
			if i+1 < len(flagArgs) && !strings.HasPrefix(flagArgs[i+1], "-") {
				if isProtectedGitConfigKV(flagArgs[i+1], true) {
					return fmt.Errorf("gitx: refusing protected git config override %q", flagArgs[i+1])
				}
				i++
			}
		case strings.HasPrefix(arg, "-c") && len(arg) > 2:
			kv := strings.TrimPrefix(arg, "-c")
			if isProtectedGitConfigKV(kv, true) {
				return fmt.Errorf("gitx: refusing protected git config override %q", kv)
			}
		case arg == "--config":
			if i+1 < len(flagArgs) && !strings.HasPrefix(flagArgs[i+1], "-") {
				if isProtectedGitConfigKV(flagArgs[i+1], true) {
					return fmt.Errorf("gitx: refusing protected git config override %q", flagArgs[i+1])
				}
				i++
			}
		case strings.HasPrefix(arg, "--config="):
			kv := strings.TrimPrefix(arg, "--config=")
			if isProtectedGitConfigKV(kv, true) {
				return fmt.Errorf("gitx: refusing protected git config override %q", kv)
			}
		case strings.HasPrefix(arg, "--config-env="):
			kv := strings.TrimPrefix(arg, "--config-env=")
			if isProtectedGitConfigKV(kv, false) {
				return fmt.Errorf("gitx: refusing protected git config override %q", kv)
			}
		case arg == "--config-env":
			if i+1 < len(flagArgs) && !strings.HasPrefix(flagArgs[i+1], "-") {
				if isProtectedGitConfigKV(flagArgs[i+1], false) {
					return fmt.Errorf("gitx: refusing protected git config override %q", flagArgs[i+1])
				}
				i++
			}
		}
	}
	return nil
}

// CappedBuffer retains at most Limit bytes (when Limit > 0), discarding excess bytes
// and optionally invoking OnOverflow once when truncation begins.
type CappedBuffer struct {
	OnOverflow func()
	buf        bytes.Buffer
	Limit      int
	overflowed bool
}

// Write implements io.Writer, silently dropping bytes past Limit while marking Overflowed.
func (c *CappedBuffer) Write(p []byte) (int, error) {
	if c.Limit <= 0 {
		return c.buf.Write(p)
	}
	rem := c.Limit - c.buf.Len()
	if rem > 0 {
		if len(p) <= rem {
			return c.buf.Write(p)
		}
		_, _ = c.buf.Write(p[:rem])
	}
	if len(p) > 0 && !c.overflowed {
		c.overflowed = true
		if c.OnOverflow != nil {
			c.OnOverflow()
		}
	}
	return len(p), nil
}

// Bytes returns the retained bytes.
func (c *CappedBuffer) Bytes() []byte { return c.buf.Bytes() }

// String returns the retained output as a string.
func (c *CappedBuffer) String() string { return c.buf.String() }

// Len returns the number of retained bytes.
func (c *CappedBuffer) Len() int { return c.buf.Len() }

// Overflowed reports whether any written bytes exceeded Limit.
func (c *CappedBuffer) Overflowed() bool { return c.overflowed }

// Options configures a single hardened git subprocess execution.
type Options struct {
	Stdin                  io.Reader
	Dir                    string
	ExtraEnv               []string
	ConfigArgs             []string
	StdoutLimit            int
	StderrLimit            int
	WaitDelay              time.Duration
	AllowLocalFileProtocol bool
	CancelOnOverflow       bool
}

// Result holds captured stdout/stderr and truncation metadata from Run.
type Result struct {
	Stdout    string
	Stderr    string
	Truncated bool
}

// Run executes git with hardened defaults (SafeBaseArgs, MinimalEnv, and process-group cancellation).
// On non-zero exit or cancellation, Run returns the captured Result alongside the command error so
// callers using CancelOnOverflow can inspect res.Truncated and partial res.Stdout explicitly.
func Run(ctx context.Context, opts Options, args ...string) (Result, error) {
	runCtx := ctx
	var cancel context.CancelFunc
	if opts.CancelOnOverflow {
		runCtx, cancel = context.WithCancel(ctx)
		defer cancel()
	}

	if err := validateGitConfigFlags(opts.ConfigArgs, false); err != nil {
		return Result{}, err
	}
	if err := validateGitConfigFlags(args, true); err != nil {
		return Result{}, err
	}

	// Place SafeBaseArgs AFTER opts.ConfigArgs because git evaluates -c flags left-to-right
	// (last value wins), ensuring baseline hardening cannot be overridden by ConfigArgs.
	// Only an explicit AllowLocalFileProtocol opt-in re-enables local file:// clones.
	extraCap := len(opts.ConfigArgs) + len(SafeBaseArgs()) + len(args)
	if opts.AllowLocalFileProtocol {
		extraCap += 2
	}
	cfgArgs := make([]string, 0, extraCap)
	if len(opts.ConfigArgs) > 0 {
		cfgArgs = append(cfgArgs, opts.ConfigArgs...)
	}
	cfgArgs = append(cfgArgs, SafeBaseArgs()...)
	if opts.AllowLocalFileProtocol {
		cfgArgs = append(cfgArgs, "-c", "protocol.file.allow=always")
	}
	fullArgs := make([]string, 0, len(cfgArgs)+len(args))
	fullArgs = append(fullArgs, cfgArgs...)
	fullArgs = append(fullArgs, args...)

	cmd := exec.CommandContext(runCtx, "git", fullArgs...) //nolint:gosec // git binary is fixed and arguments are structured flags
	waitDelay := opts.WaitDelay
	if waitDelay <= 0 {
		waitDelay = DefaultWaitDelay
	}
	ConfigureCommandCancellation(cmd, waitDelay)
	if opts.Dir != "" {
		cmd.Dir = opts.Dir
	} else if wd, err := os.Getwd(); err != nil || wd == "" {
		cmd.Dir = os.TempDir()
	} else if _, err := os.Stat(wd); err != nil {
		cmd.Dir = os.TempDir()
	}
	cmd.Env = MinimalEnv(opts.ExtraEnv)
	if opts.Stdin != nil {
		cmd.Stdin = opts.Stdin
	}

	stdout := &CappedBuffer{Limit: opts.StdoutLimit}
	if opts.CancelOnOverflow && cancel != nil {
		stdout.OnOverflow = cancel
	}
	stderr := &CappedBuffer{Limit: opts.StderrLimit}
	cmd.Stdout = stdout
	cmd.Stderr = stderr

	err := cmd.Run()
	res := Result{
		Stdout:    stdout.String(),
		Stderr:    stderr.String(),
		Truncated: stdout.Overflowed(),
	}
	if err != nil {
		msg := strings.TrimSpace(res.Stderr)
		if msg == "" {
			return res, err
		}
		return res, fmt.Errorf("%s: %w", msg, err)
	}
	return res, nil
}
