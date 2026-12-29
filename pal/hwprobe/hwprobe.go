// Package hwprobe collects cross-platform host hardware, disk capacity, and
// load snapshots using zero-CGO primitives built on pal/sysinfo.
package hwprobe

import (
	"context"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/dervgen/solum/pal/sysinfo"
)

// Snapshot describes a point-in-time non-sensitive hardware and load report for a host.
type Snapshot struct {
	SampledAt   time.Time `json:"sampled_at"`
	OS          string    `json:"os"`
	Arch        string    `json:"arch"`
	Hostname    string    `json:"hostname"`
	GPUVendor   string    `json:"gpu_vendor,omitempty"`
	GPUModel    string    `json:"gpu_model,omitempty"`
	LoadAvg1    float64   `json:"load_avg_1"`
	CPUCores    int       `json:"cpu_cores"`
	MemoryGB    int       `json:"memory_gb"`
	VRAMMB      int       `json:"vram_mb,omitempty"`
	DiskFreeGB  uint64    `json:"disk_free_gb"`
	DiskTotalGB uint64    `json:"disk_total_gb"`
	GPU         bool      `json:"gpu"`
}

// Collect gathers a complete hardware and load snapshot for the filesystem containing diskPath.
// When diskPath is empty, the current working directory or temp directory is used.
func Collect(ctx context.Context, diskPath string) Snapshot {
	if ctx == nil {
		ctx = context.Background()
	}
	if strings.TrimSpace(diskPath) == "" {
		if wd, err := os.Getwd(); err == nil && wd != "" {
			diskPath = wd
		} else {
			diskPath = os.TempDir()
		}
	}

	hostname, err := os.Hostname()
	if err != nil {
		hostname = ""
	}
	hw := sysinfo.ProbeHardware(ctx)

	snap := Snapshot{
		SampledAt: time.Now().UTC(),
		OS:        runtime.GOOS,
		Arch:      runtime.GOARCH,
		Hostname:  hostname,
		CPUCores:  runtime.NumCPU(),
		LoadAvg1:  probeLoadAvg1(),
	}
	if hw != nil {
		snap.CPUCores = hw.CPUCores
		snap.MemoryGB = hw.MemoryGB
		snap.GPU = hw.GPU
		snap.GPUVendor = hw.GPUVendor
		snap.GPUModel = hw.GPUModel
		snap.VRAMMB = hw.VRAMMB
	}
	if freeBytes, totalBytes, err := diskCapacityBytes(diskPath); err == nil {
		snap.DiskFreeGB = freeBytes / (1024 * 1024 * 1024)
		snap.DiskTotalGB = totalBytes / (1024 * 1024 * 1024)
	}
	return snap
}

func probeLoadAvg1() float64 {
	if runtime.GOOS != "linux" {
		return 0
	}
	raw, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return 0
	}
	fields := strings.Fields(string(raw))
	if len(fields) == 0 {
		return 0
	}
	v, err := strconv.ParseFloat(fields[0], 64)
	if err != nil {
		return 0
	}
	return v
}
