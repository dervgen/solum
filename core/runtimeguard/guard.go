// Package runtimeguard provides automatic Go runtime tuning based on container
// cgroup limits. It detects cgroups v2/v1 memory caps and sets GOMEMLIMIT
// accordingly, with safe ratio clamping and minimum-memory guards.
package runtimeguard

import (
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
)

const (
	// defaultMemoryRatio is the fraction of cgroup memory to set as GOMEMLIMIT.
	defaultMemoryRatio = 0.90

	// defaultMinMemoryLimitBytes is the minimum memory limit below which
	// GOMEMLIMIT is not set, to avoid starving tiny containers.
	defaultMinMemoryLimitBytes = 64 << 20 // 64 MiB

	// minRatio is the lower clamp for MemoryRatio.
	minRatio = 0.50

	// maxRatio is the upper clamp for MemoryRatio.
	maxRatio = 0.95

	// cgroupV1Sentinel is the value at or above which cgroups v1 reports
	// "no limit" (typically 2^63 - page_size or similar large values).
	cgroupV1Sentinel = 1 << 60
)

// Options configures the runtime guard initialization.
type Options struct {
	// Logger receives informational messages about detected limits.
	// Nil silences all output.
	Logger *slog.Logger

	// CgroupRoot overrides the cgroup filesystem root for testing.
	// Defaults to "" which uses the real /proc and /sys paths.
	CgroupRoot string

	// MemoryRatio is the fraction of detected cgroup memory to set as
	// GOMEMLIMIT. Clamped to [0.50, 0.95]. Zero defaults to 0.90.
	MemoryRatio float64

	// MinMemoryLimitBytes is the minimum cgroup memory in bytes below which
	// GOMEMLIMIT is not set. Zero defaults to 64 MiB.
	MinMemoryLimitBytes int64
}

// Report contains the runtime configuration state after Init completes.
type Report struct {
	// GOMAXPROCS is the value of runtime.GOMAXPROCS after Init.
	GOMAXPROCS int

	// NumCPU is the number of logical CPUs visible to the process.
	NumCPU int

	// CgroupMemoryBytes is the raw cgroup memory limit detected, or 0 if
	// none was found.
	CgroupMemoryBytes int64

	// MemoryLimitBytes is the GOMEMLIMIT value actually set (after applying
	// the ratio), or 0 if GOMEMLIMIT was not changed.
	MemoryLimitBytes int64

	// EnvOverride is true when the GOMEMLIMIT environment variable was
	// already set, causing Init to skip automatic adjustment.
	EnvOverride bool
}

// Init detects container cgroup memory limits and tunes GOMEMLIMIT accordingly.
//
// Behavior:
//   - If GOMEMLIMIT is already set via environment variable, Init respects
//     the explicit value and reports EnvOverride=true.
//   - On cgroups v2, reads memory.max from the process's cgroup hierarchy.
//   - On cgroups v1, reads memory.limit_in_bytes, filtering sentinel values.
//   - On non-Linux (macOS, Windows), silently returns a zero-limit report.
//   - The computed limit is ratio × cgroupMemory, clamped to [0.50, 0.95].
//   - If the cgroup memory is below MinMemoryLimitBytes, GOMEMLIMIT is not set.
func Init(opts Options) Report {
	ratio := opts.MemoryRatio
	if ratio == 0 {
		ratio = defaultMemoryRatio
	}
	ratio = clampFloat64(ratio, minRatio, maxRatio)

	minMem := opts.MinMemoryLimitBytes
	if minMem == 0 {
		minMem = defaultMinMemoryLimitBytes
	}

	logger := opts.Logger
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError + 1}))
	}

	report := Report{
		GOMAXPROCS: runtime.GOMAXPROCS(0),
		NumCPU:     runtime.NumCPU(),
	}

	// Check for explicit GOMEMLIMIT environment variable.
	if envVal, ok := os.LookupEnv("GOMEMLIMIT"); ok && envVal != "" {
		report.EnvOverride = true
		logger.Info("runtimeguard: GOMEMLIMIT already set via env, skipping auto-tune",
			"GOMEMLIMIT", envVal)
		return report
	}

	cgroupMem := detectCgroupMemory(opts.CgroupRoot, logger)
	report.CgroupMemoryBytes = cgroupMem

	if cgroupMem <= 0 {
		logger.Info("runtimeguard: no cgroup memory limit detected, skipping GOMEMLIMIT")
		return report
	}

	if cgroupMem < minMem {
		logger.Info("runtimeguard: cgroup memory below minimum, skipping GOMEMLIMIT",
			"cgroupMemoryBytes", cgroupMem,
			"minMemoryLimitBytes", minMem)
		return report
	}

	limit := int64(float64(cgroupMem) * ratio)
	report.MemoryLimitBytes = limit

	debug.SetMemoryLimit(limit)
	logger.Info("runtimeguard: GOMEMLIMIT set",
		"cgroupMemoryBytes", cgroupMem,
		"ratio", ratio,
		"memoryLimitBytes", limit)

	return report
}

// detectCgroupMemory attempts to read the cgroup memory limit.
// It tries cgroups v2 first, then falls back to v1.
func detectCgroupMemory(cgroupRoot string, logger *slog.Logger) int64 {
	if mem := detectCgroupV2Memory(cgroupRoot, logger); mem > 0 {
		return mem
	}
	return detectCgroupV1Memory(cgroupRoot, logger)
}

// detectCgroupV2Memory reads memory.max from the cgroups v2 hierarchy.
func detectCgroupV2Memory(cgroupRoot string, logger *slog.Logger) int64 {
	// Determine the cgroup path from /proc/self/cgroup.
	procDir := "/proc/self"
	if cgroupRoot != "" {
		procDir = filepath.Join(cgroupRoot, "proc", "self")
	}

	data, err := readScopedFile(procDir, "cgroup")
	if err != nil {
		logger.Debug("runtimeguard: cannot read proc cgroup", "dir", procDir, "err", err)
		return 0
	}

	cgroupPath := parseCgroupV2Path(string(data))
	if cgroupPath == "" {
		return 0
	}

	// Walk from the leaf cgroup directory up to cgroupBase so parent .slice
	// memory caps are respected when leaf memory.max is "max" (or looser than parent).
	cgroupBase := "/sys/fs/cgroup"
	if cgroupRoot != "" {
		cgroupBase = filepath.Join(cgroupRoot, "sys", "fs", "cgroup")
	}
	cgroupBase = filepath.Clean(cgroupBase)

	rel := strings.TrimPrefix(filepath.Clean("/"+cgroupPath), "/")
	curDir := cgroupBase
	if rel != "" && rel != "." {
		curDir = filepath.Join(cgroupBase, rel)
	}

	var minLimit int64
	for {
		if mem := readMemoryFile(curDir, "memory.max", logger); mem > 0 {
			if minLimit == 0 || mem < minLimit {
				minLimit = mem
			}
		}
		if curDir == cgroupBase {
			break
		}
		parent := filepath.Dir(curDir)
		if parent == curDir || !strings.HasPrefix(parent, cgroupBase) {
			break
		}
		curDir = parent
	}
	return minLimit
}

// detectCgroupV1Memory reads memory.limit_in_bytes from the cgroups v1 hierarchy.
func detectCgroupV1Memory(cgroupRoot string, logger *slog.Logger) int64 {
	cgroupBase := "/sys/fs/cgroup/memory"
	if cgroupRoot != "" {
		cgroupBase = filepath.Join(cgroupRoot, "sys", "fs", "cgroup", "memory")
	}

	mem := readMemoryFile(cgroupBase, "memory.limit_in_bytes", logger)

	// Filter sentinel values indicating "no limit".
	if mem >= cgroupV1Sentinel {
		logger.Debug("runtimeguard: cgroups v1 sentinel detected, treating as no limit",
			"value", mem)
		return 0
	}
	return mem
}

// parseCgroupV2Path parses /proc/self/cgroup content for the cgroups v2 entry
// (hierarchy-ID "0") and returns the cgroup path. Returns "" if not found.
func parseCgroupV2Path(content string) string {
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		// cgroups v2 format: "0::<path>"
		parts := strings.SplitN(line, ":", 3)
		if len(parts) == 3 && parts[0] == "0" && parts[1] == "" {
			return parts[2]
		}
	}
	return ""
}

// readMemoryFile reads a cgroup memory file and parses it as int64 bytes.
// Returns 0 on any error or if the file contains "max" (cgroups v2 unlimited).
func readMemoryFile(dir, name string, logger *slog.Logger) int64 {
	data, err := readScopedFile(dir, name)
	if err != nil {
		logger.Debug("runtimeguard: cannot read memory file", "dir", dir, "file", name, "err", err)
		return 0
	}

	content := strings.TrimSpace(string(data))
	if content == "max" {
		logger.Debug("runtimeguard: memory.max is 'max' (unlimited)")
		return 0
	}

	val, err := strconv.ParseInt(content, 10, 64)
	if err != nil {
		logger.Debug("runtimeguard: cannot parse memory value",
			"dir", dir, "file", name, "content", content, "err", err)
		return 0
	}
	if val <= 0 {
		return 0
	}
	return val
}

func readScopedFile(dir, name string) ([]byte, error) {
	root, err := os.OpenRoot(filepath.Clean(dir))
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	return root.ReadFile(name)
}

// clampFloat64 clamps v to the range [lo, hi].
func clampFloat64(v, lo, hi float64) float64 {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

// String returns a human-readable summary of the report.
func (r Report) String() string {
	if r.EnvOverride {
		return fmt.Sprintf("runtimeguard: GOMAXPROCS=%d NumCPU=%d (GOMEMLIMIT env override)",
			r.GOMAXPROCS, r.NumCPU)
	}
	if r.MemoryLimitBytes > 0 {
		return fmt.Sprintf("runtimeguard: GOMAXPROCS=%d NumCPU=%d CgroupMem=%dMiB GOMEMLIMIT=%dMiB",
			r.GOMAXPROCS, r.NumCPU, r.CgroupMemoryBytes>>20, r.MemoryLimitBytes>>20)
	}
	return fmt.Sprintf("runtimeguard: GOMAXPROCS=%d NumCPU=%d (no cgroup memory limit)",
		r.GOMAXPROCS, r.NumCPU)
}
