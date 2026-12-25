package sysinfo

import (
	"context"
	"testing"
	"time"
)

func TestParseParsersAndHardwareCache(t *testing.T) {
	if gb := parseProcMeminfoGB("MemTotal:       33554432 kB\nMemFree: 1000 kB\n"); gb != 32 {
		t.Fatalf("expected 32 GB, got %d", gb)
	}
	ok, vendor, model, vram := parseNvidiaSMIOutput("NVIDIA RTX 4090, 24564\n")
	if !ok || vendor != "nvidia" || model != "NVIDIA RTX 4090" || vram != 24564 {
		t.Fatalf("unexpected nvidia parse: ok=%v vendor=%q model=%q vram=%d", ok, vendor, model, vram)
	}

	calls := 0
	now := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	cache := &HardwareCache{
		ttl: time.Minute,
		now: func() time.Time { return now },
		probeFn: func(context.Context) *HardwareSummary {
			calls++
			return &HardwareSummary{CPUCores: 8, MemoryGB: 32}
		},
	}
	h1 := cache.Get(context.Background())
	h2 := cache.Get(context.Background())
	if calls != 1 || h1.CPUCores != 8 || h2.MemoryGB != 32 {
		t.Fatalf("expected cached result with 1 probe call, got calls=%d", calls)
	}
	now = now.Add(2 * time.Minute)
	_ = cache.Get(context.Background())
	if calls != 2 {
		t.Fatalf("expected refresh after ttl, got calls=%d", calls)
	}
}
