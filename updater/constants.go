package updater

import (
	"io"
	"log/slog"
)

const (
	modeApply  = "apply"
	modeNotify = "notify"
	modeOff    = "off"

	trackStable = "stable"
	trackCanary = "canary"

	urgencyNormal   = "normal"
	urgencySecurity = "security"

	stateIdle                 = "idle"
	stateDisabled             = "disabled"
	statePendingVerify        = "pending_verify"
	stateRolledBack           = "rolled_back"
	stateError                = "error"
	stateUpToDate             = "up_to_date"
	stateDeferredBusy         = "deferred_busy"
	stateSkippedDevBuild      = "skipped_dev_build"
	stateSkippedFailedVersion = "skipped_failed_version"

	osWindows = "windows"
)

func saveStateBestEffort(dir string, st UpdateState) {
	if err := SaveUpdateState(dir, st); err != nil {
		slog.Debug("updater: best-effort SaveUpdateState failed", "error", err)
	}
}

func closeBestEffort(c io.Closer) {
	if c == nil {
		return
	}
	if err := c.Close(); err != nil {
		slog.Debug("updater: close ignored", "error", err)
	}
}
