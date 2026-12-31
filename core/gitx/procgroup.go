package gitx

import (
	"os/exec"
	"time"

	"github.com/dervgen/solum/core/procgroup"
)

// ConfigureCommandCancellation configures process-group isolation and termination delays
// so canceling ctx terminates the subprocess tree rather than leaving grandchildren holding pipes open.
// It delegates to github.com/dervgen/solum/core/procgroup.ConfigureCancellation.
func ConfigureCommandCancellation(cmd *exec.Cmd, waitDelay time.Duration) {
	procgroup.ConfigureCancellation(cmd, waitDelay)
}
