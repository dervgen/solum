package proc

import (
	"os/exec"
	"testing"
)

func TestConfigureWorkerCmdAndAttach(t *testing.T) {
	cmd := exec.Command("echo", "ok")
	ConfigureWorkerCmd(cmd)
	cleanup := AttachWorkerJob(cmd)
	if cleanup == nil {
		t.Fatalf("expected non-nil cleanup function")
	}
	cleanup()
}
