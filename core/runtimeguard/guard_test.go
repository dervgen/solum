package runtimeguard

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// setupFakeCgroup creates a temporary directory tree mimicking cgroup filesystem
// and returns the root path for use as Options.CgroupRoot.
func setupFakeCgroup(t *testing.T, cgroupV2Path, memoryMaxContent string) string {
	t.Helper()
	root := t.TempDir()

	// Create /proc/self/cgroup
	procDir := filepath.Join(root, "proc", "self")
	if err := os.MkdirAll(procDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cgroupContent := "0::" + cgroupV2Path + "\n"
	if err := os.WriteFile(filepath.Join(procDir, "cgroup"), []byte(cgroupContent), 0o644); err != nil {
		t.Fatal(err)
	}

	// Create /sys/fs/cgroup/<path>/memory.max
	memDir := filepath.Join(root, "sys", "fs", "cgroup", cgroupV2Path)
	if err := os.MkdirAll(memDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(memDir, "memory.max"), []byte(memoryMaxContent), 0o644); err != nil {
		t.Fatal(err)
	}

	return root
}

// setupFakeCgroupV1 creates a temporary directory tree for cgroups v1.
func setupFakeCgroupV1(t *testing.T, limitBytes string) string {
	t.Helper()
	root := t.TempDir()

	// Create /proc/self/cgroup with a non-v2 entry (no "0::" line).
	procDir := filepath.Join(root, "proc", "self")
	if err := os.MkdirAll(procDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cgroupContent := "12:memory:/docker/abc123\n"
	if err := os.WriteFile(filepath.Join(procDir, "cgroup"), []byte(cgroupContent), 0o644); err != nil {
		t.Fatal(err)
	}

	// Create /sys/fs/cgroup/memory/memory.limit_in_bytes
	memDir := filepath.Join(root, "sys", "fs", "cgroup", "memory")
	if err := os.MkdirAll(memDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(memDir, "memory.limit_in_bytes"), []byte(limitBytes), 0o644); err != nil {
		t.Fatal(err)
	}

	return root
}

func TestInit_CgroupsV2_NormalPath(t *testing.T) {
	t.Setenv("GOMEMLIMIT", "")
	// 1 GiB container.
	var memBytes int64 = 1 << 30 // 1073741824
	root := setupFakeCgroup(t, "/kubepods/pod-abc", "1073741824\n")

	report := Init(Options{
		CgroupRoot: root,
	})

	if report.CgroupMemoryBytes != memBytes {
		t.Fatalf("expected CgroupMemoryBytes=%d, got %d", memBytes, report.CgroupMemoryBytes)
	}

	expectedLimit := int64(float64(memBytes) * defaultMemoryRatio)
	if report.MemoryLimitBytes != expectedLimit {
		t.Fatalf("expected MemoryLimitBytes=%d, got %d", expectedLimit, report.MemoryLimitBytes)
	}
	if report.EnvOverride {
		t.Fatal("unexpected EnvOverride=true")
	}
	if report.GOMAXPROCS <= 0 {
		t.Fatalf("expected positive GOMAXPROCS, got %d", report.GOMAXPROCS)
	}
	if report.NumCPU != runtime.NumCPU() {
		t.Fatalf("expected NumCPU=%d, got %d", runtime.NumCPU(), report.NumCPU)
	}
}

func TestInit_CgroupsV2_Unlimited(t *testing.T) {
	t.Setenv("GOMEMLIMIT", "")
	root := setupFakeCgroup(t, "/", "max\n")

	report := Init(Options{
		CgroupRoot: root,
	})

	if report.CgroupMemoryBytes != 0 {
		t.Fatalf("expected CgroupMemoryBytes=0 for 'max', got %d", report.CgroupMemoryBytes)
	}
	if report.MemoryLimitBytes != 0 {
		t.Fatalf("expected MemoryLimitBytes=0, got %d", report.MemoryLimitBytes)
	}
}

func TestInit_CgroupsV1_Fallback(t *testing.T) {
	t.Setenv("GOMEMLIMIT", "")
	var memBytes int64 = 512 << 20 // 512 MiB
	root := setupFakeCgroupV1(t, "536870912\n")

	report := Init(Options{
		CgroupRoot: root,
	})

	if report.CgroupMemoryBytes != memBytes {
		t.Fatalf("expected CgroupMemoryBytes=%d, got %d", memBytes, report.CgroupMemoryBytes)
	}

	expectedLimit := int64(float64(memBytes) * defaultMemoryRatio)
	if report.MemoryLimitBytes != expectedLimit {
		t.Fatalf("expected MemoryLimitBytes=%d, got %d", expectedLimit, report.MemoryLimitBytes)
	}
}

func TestInit_CgroupsV1_Sentinel(t *testing.T) {
	t.Setenv("GOMEMLIMIT", "")
	// Sentinel value >= 1<<60 should be treated as "no limit".
	root := setupFakeCgroupV1(t, "9223372036854771712\n")

	report := Init(Options{
		CgroupRoot: root,
	})

	if report.CgroupMemoryBytes != 0 {
		t.Fatalf("expected CgroupMemoryBytes=0 for sentinel, got %d", report.CgroupMemoryBytes)
	}
	if report.MemoryLimitBytes != 0 {
		t.Fatalf("expected MemoryLimitBytes=0, got %d", report.MemoryLimitBytes)
	}
}

func TestInit_EnvOverride(t *testing.T) {
	t.Setenv("GOMEMLIMIT", "256MiB")

	report := Init(Options{})

	if !report.EnvOverride {
		t.Fatal("expected EnvOverride=true when GOMEMLIMIT is set")
	}
	if report.CgroupMemoryBytes != 0 {
		t.Fatalf("expected CgroupMemoryBytes=0 on env override, got %d", report.CgroupMemoryBytes)
	}
	if report.MemoryLimitBytes != 0 {
		t.Fatalf("expected MemoryLimitBytes=0 on env override, got %d", report.MemoryLimitBytes)
	}
}

func TestInit_SmallContainerSkip(t *testing.T) {
	t.Setenv("GOMEMLIMIT", "")
	// 32 MiB container — below the default 64 MiB minimum.
	const memBytes = 32 << 20 // 33554432
	root := setupFakeCgroup(t, "/tiny", "33554432\n")

	report := Init(Options{
		CgroupRoot: root,
	})

	if report.CgroupMemoryBytes != memBytes {
		t.Fatalf("expected CgroupMemoryBytes=%d, got %d", memBytes, report.CgroupMemoryBytes)
	}
	if report.MemoryLimitBytes != 0 {
		t.Fatalf("expected MemoryLimitBytes=0 for small container, got %d", report.MemoryLimitBytes)
	}
}

func TestInit_NonLinuxSilent(t *testing.T) {
	t.Setenv("GOMEMLIMIT", "")
	// Use an empty CgroupRoot that doesn't exist — simulates non-Linux.
	root := t.TempDir() // empty dir, no proc/sys files

	report := Init(Options{
		CgroupRoot: root,
	})

	if report.CgroupMemoryBytes != 0 {
		t.Fatalf("expected CgroupMemoryBytes=0 on non-Linux, got %d", report.CgroupMemoryBytes)
	}
	if report.MemoryLimitBytes != 0 {
		t.Fatalf("expected MemoryLimitBytes=0 on non-Linux, got %d", report.MemoryLimitBytes)
	}
	if report.EnvOverride {
		t.Fatal("unexpected EnvOverride=true")
	}
}

func TestInit_RatioClamping(t *testing.T) {
	t.Setenv("GOMEMLIMIT", "")
	const memBytes = 1 << 30
	root := setupFakeCgroup(t, "/clamp-test", "1073741824\n")

	tests := []struct {
		name     string
		ratio    float64
		expected float64
	}{
		{"below_min", 0.10, minRatio},
		{"above_max", 0.99, maxRatio},
		{"within_range", 0.80, 0.80},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			report := Init(Options{
				CgroupRoot:  root,
				MemoryRatio: tt.ratio,
			})

			expectedLimit := int64(float64(memBytes) * tt.expected)
			if report.MemoryLimitBytes != expectedLimit {
				t.Fatalf("ratio=%f: expected MemoryLimitBytes=%d, got %d",
					tt.ratio, expectedLimit, report.MemoryLimitBytes)
			}
		})
	}
}

func TestParseCgroupV2Path(t *testing.T) {
	tests := []struct {
		name    string
		content string
		want    string
	}{
		{"standard", "0::/kubepods/burstable/pod-xyz\n", "/kubepods/burstable/pod-xyz"},
		{"root", "0::/\n", "/"},
		{"with_v1_entries", "12:memory:/docker/abc\n5:cpu:/docker/abc\n0::/system.slice\n", "/system.slice"},
		{"no_v2", "12:memory:/docker/abc\n", ""},
		{"empty", "", ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := parseCgroupV2Path(tt.content)
			if got != tt.want {
				t.Fatalf("parseCgroupV2Path(%q) = %q, want %q", tt.content, got, tt.want)
			}
		})
	}
}

func TestClampFloat64(t *testing.T) {
	tests := []struct {
		v, lo, hi, want float64
	}{
		{0.3, 0.5, 0.95, 0.5},
		{0.99, 0.5, 0.95, 0.95},
		{0.75, 0.5, 0.95, 0.75},
	}
	for _, tt := range tests {
		got := clampFloat64(tt.v, tt.lo, tt.hi)
		if got != tt.want {
			t.Fatalf("clampFloat64(%f, %f, %f) = %f, want %f", tt.v, tt.lo, tt.hi, got, tt.want)
		}
	}
}

func TestReport_String(t *testing.T) {
	r := Report{GOMAXPROCS: 4, NumCPU: 4, EnvOverride: true}
	s := r.String()
	if s == "" {
		t.Fatal("expected non-empty string")
	}

	mem := int64(1 << 30)
	r2 := Report{GOMAXPROCS: 8, NumCPU: 8, CgroupMemoryBytes: mem, MemoryLimitBytes: int64(float64(mem) * 0.9)}
	s2 := r2.String()
	if s2 == "" {
		t.Fatal("expected non-empty string")
	}

	r3 := Report{GOMAXPROCS: 2, NumCPU: 2}
	s3 := r3.String()
	if s3 == "" {
		t.Fatal("expected non-empty string")
	}
}

func TestInit_CgroupsV2_WalksParentSliceWhenLeafIsMax(t *testing.T) {
	t.Setenv("GOMEMLIMIT", "")
	// Leaf cgroup has "max", parent .slice has 512 MiB cap.
	var parentMem int64 = 512 << 20
	root := setupFakeCgroup(t, "/system.slice/dervgen.service", "max\n")
	parentSliceDir := filepath.Join(root, "sys", "fs", "cgroup", "system.slice")
	if err := os.WriteFile(filepath.Join(parentSliceDir, "memory.max"), []byte("536870912\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	report := Init(Options{CgroupRoot: root})
	if report.CgroupMemoryBytes != parentMem {
		t.Fatalf("expected parent slice CgroupMemoryBytes=%d, got %d", parentMem, report.CgroupMemoryBytes)
	}
	wantLimit := int64(float64(parentMem) * defaultMemoryRatio)
	if report.MemoryLimitBytes != wantLimit {
		t.Fatalf("expected MemoryLimitBytes=%d, got %d", wantLimit, report.MemoryLimitBytes)
	}

	// Tighter parent cap (512 MiB) must win over looser leaf cap (1 GiB).
	leafDir := filepath.Join(root, "sys", "fs", "cgroup", "system.slice", "dervgen.service")
	if err := os.WriteFile(filepath.Join(leafDir, "memory.max"), []byte("1073741824\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	report2 := Init(Options{CgroupRoot: root})
	if report2.CgroupMemoryBytes != parentMem {
		t.Fatalf("expected tighter parent cap %d, got %d", parentMem, report2.CgroupMemoryBytes)
	}
}
