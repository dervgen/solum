// Package testutil provides zero-dependency goroutine leak verification helpers
// for solum/core tests without introducing external test dependencies into go.mod.
package testutil

import (
	"runtime"
	"strings"
	"testing"
	"time"
)

// VerifyNoGoroutineLeaks waits briefly for background goroutines spawned during
// a test to settle and fails t if the goroutine count stays above baseline.
func VerifyNoGoroutineLeaks(t *testing.T, baseline int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if runtime.NumGoroutine() <= baseline {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	if cur := runtime.NumGoroutine(); cur > baseline {
		buf := make([]byte, 64<<10)
		n := runtime.Stack(buf, true)
		// Filter only when truly above baseline to help debugging.
		stacks := strings.TrimSpace(string(buf[:n]))
		t.Errorf("goroutine leak detected: baseline=%d current=%d\n%s", baseline, cur, stacks)
	}
}
