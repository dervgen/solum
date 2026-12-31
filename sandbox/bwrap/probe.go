package bwrap

import (
	"context"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/dervgen/solum/sandbox/procgroup"
)

const bwrapProbeTimeout = 3 * time.Second

var tmpfsSizeSupportCache sync.Map // map[string]bool keyed by canonical bwrap binary path

func canonicalBwrapPath(bwrapPath string) (execPath, cacheKey string) {
	execPath = strings.TrimSpace(bwrapPath)
	if execPath == "" {
		execPath = "bwrap"
	}
	resolved := execPath
	if lookedUp, err := exec.LookPath(execPath); err == nil && lookedUp != "" {
		resolved = lookedUp
	}
	if abs, err := filepath.Abs(resolved); err == nil && abs != "" {
		resolved = abs
	}
	if eval, err := filepath.EvalSymlinks(resolved); err == nil && eval != "" {
		resolved = eval
	}
	return execPath, filepath.Clean(resolved)
}

// SupportsTmpfsSize reports whether the bubblewrap binary at bwrapPath supports
// the --size flag (introduced in bubblewrap 0.7.0; Ubuntu 22.04 LTS ships 0.6.1).
// Results are cached per canonical binary path to avoid repeated fork/exec overhead.
func SupportsTmpfsSize(bwrapPath string) bool {
	return SupportsTmpfsSizeContext(context.Background(), bwrapPath)
}

// SupportsTmpfsSizeContext is like SupportsTmpfsSize but bounds the probe using ctx
// (capped at 3s). Caller cancellation or probe timeout does not pollute the process cache.
func SupportsTmpfsSizeContext(ctx context.Context, bwrapPath string) bool {
	if ctx == nil {
		ctx = context.Background()
	}
	execPath, cacheKey := canonicalBwrapPath(bwrapPath)
	if cached, ok := tmpfsSizeSupportCache.Load(cacheKey); ok {
		if supported, isBool := cached.(bool); isBool {
			return supported
		}
	}
	if ctx.Err() != nil {
		return false
	}
	probeCtx, cancel := context.WithTimeout(ctx, bwrapProbeTimeout)
	defer cancel()
	cmd := exec.CommandContext(probeCtx, execPath, "--help") //nolint:gosec // G204: probing configured bwrap binary flags
	procgroup.ConfigureCancellation(cmd, time.Second)
	out, err := cmd.CombinedOutput()
	if ctx.Err() != nil || probeCtx.Err() != nil {
		return false
	}
	if err != nil && len(out) == 0 {
		tmpfsSizeSupportCache.Store(cacheKey, false)
		return false
	}
	supported := strings.Contains(string(out), "--size")
	tmpfsSizeSupportCache.Store(cacheKey, supported)
	return supported
}
