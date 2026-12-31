package procgroup

import (
	"os/exec"
	"testing"
	"time"
)

func TestNilAndUnstartedSafe(t *testing.T) {
	SetProcessGroup(nil)
	ConfigureCancellation(nil, time.Second)
	if err := KillProcessGroup(nil); err != nil {
		t.Fatalf("KillProcessGroup(nil) returned unexpected error: %v", err)
	}
	if err := KillProcessGroup(&exec.Cmd{}); err != nil {
		t.Fatalf("KillProcessGroup(unstarted) returned unexpected error: %v", err)
	}
}
