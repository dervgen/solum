package updater

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/dervgen/solum/core/atomicfile"
)

const (
	updateStateFileName     = "update_state.json"
	updateLockFileName      = "update.lock"
	maxFailedVersions       = 20
	updateVerifyWindow      = 5 * time.Minute
	updateStabilityDuration = 60 * time.Second
	maxVerifyCrashCount     = 3
)

// UpdateState tracks persistent self-update anti-rollback watermarks, ETag caching,
// two-stage post-swap health verification, and crash-loop version blacklisting.
type UpdateState struct {
	LastSeqByTrack  map[string]uint64 `json:"last_seq_by_track,omitempty"`
	ETagByTrack     map[string]string `json:"etag_by_track,omitempty"`
	StartedAt       time.Time         `json:"started_at,omitzero"`
	VerifyDeadline  time.Time         `json:"verify_deadline,omitzero"`
	LastCheckAt     time.Time         `json:"last_check_at,omitzero"`
	LastAppliedAt   time.Time         `json:"last_applied_at,omitzero"`
	InstallID       string            `json:"install_id,omitempty"`
	Phase           string            `json:"phase,omitempty"` // "" | stateIdle | statePendingVerify | "verified" | stateRolledBack
	FromVersion     string            `json:"from_version,omitempty"`
	ToVersion       string            `json:"to_version,omitempty"`
	Track           string            `json:"track,omitempty"`
	BackupPath      string            `json:"backup_path,omitempty"`
	LastGoodVersion string            `json:"last_good_version,omitempty"`
	LatestVersion   string            `json:"latest_version,omitempty"`
	LastStatus      string            `json:"last_status,omitempty"`
	LastError       string            `json:"last_error,omitempty"`
	FailedVersions  []string          `json:"failed_versions,omitempty"`
	CrashCount      int               `json:"crash_count,omitempty"`
}

// UpdateStatusSnapshot exposes redacted auto-update state in LocalAPI /status, CLI status, and SSE.
type UpdateStatusSnapshot struct {
	Mode               string    `json:"mode"`
	Track              string    `json:"track"`
	State              string    `json:"state"` // idle|checking|downloading|draining|pending_verify|verified|rolled_back|disabled|skipped_dev_build|notify_readonly|notify_managed_externally|deferred_rollout|deferred_window|deferred_busy|deferred_disk_low|error
	CurrentVersion     string    `json:"current_version"`
	LatestVersion      string    `json:"latest_version,omitempty"`
	PendingVersion     string    `json:"pending_version,omitempty"`
	LastGoodVersion    string    `json:"last_good_version,omitempty"`
	LastCheckAt        time.Time `json:"last_check_at,omitzero"`
	LastAppliedAt      time.Time `json:"last_applied_at,omitzero"`
	LastError          string    `json:"last_error,omitempty"`
	FailedVersions     []string  `json:"failed_versions,omitempty"`
	UpdateAvailable    bool      `json:"update_available,omitempty"`
	ManagedExternally  bool      `json:"managed_externally,omitempty"`
	ReadOnlyBinary     bool      `json:"read_only_binary,omitempty"`
	CheckIntervalHours int       `json:"check_interval_hours,omitempty"`
}

// LoadUpdateState reads <stateDir>/update_state.json (returning zero state when absent).
func LoadUpdateState(stateDir string) (UpdateState, error) {
	if strings.TrimSpace(stateDir) == "" {
		return UpdateState{}, nil
	}
	raw, err := atomicfile.ReadFileNoFollow(filepath.Join(stateDir, updateStateFileName), 256*1024)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return UpdateState{}, nil
		}
		return UpdateState{}, err
	}
	var st UpdateState
	if err := json.Unmarshal(raw, &st); err != nil {
		return UpdateState{}, fmt.Errorf("updater: parse %s: %w", updateStateFileName, err)
	}
	return st, nil
}

// SaveUpdateState atomically persists <stateDir>/update_state.json with 0600 permissions.
func SaveUpdateState(stateDir string, st UpdateState) error {
	if strings.TrimSpace(stateDir) == "" {
		return nil
	}
	if len(st.FailedVersions) > maxFailedVersions {
		st.FailedVersions = st.FailedVersions[len(st.FailedVersions)-maxFailedVersions:]
	}
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	return atomicfile.WriteFile0600(filepath.Join(stateDir, updateStateFileName), raw)
}

// EnsureInstallID returns agentID if non-empty, otherwise returns or generates a random local install_id.
func EnsureInstallID(st *UpdateState, agentID string) (string, bool) {
	if id := strings.TrimSpace(agentID); id != "" {
		return id, false
	}
	if st != nil && strings.TrimSpace(st.InstallID) != "" {
		return strings.TrimSpace(st.InstallID), false
	}
	var buf [12]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "local-fallback", false
	}
	id := "inst_" + hex.EncodeToString(buf[:])
	if st != nil {
		st.InstallID = id
	}
	return id, true
}

// ShouldPreserveOldBinary reports whether "<exePath>.old" must be retained for pending verification rollback.
// Fails safe (returns true) when update_state.json exists but cannot be read or parsed so a corrupt/locked
// state file never causes deletion of the only rollback backup.
func ShouldPreserveOldBinary(stateDir string) bool {
	if strings.TrimSpace(stateDir) == "" {
		return false
	}
	st, err := LoadUpdateState(stateDir)
	if err != nil {
		return true
	}
	return st.Phase == statePendingVerify
}

// IsFailedVersion reports whether version is blacklisted due to a previous rollback.
func (st UpdateState) IsFailedVersion(version string) bool {
	v := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(version), "v"))
	if v == "" {
		return false
	}
	for _, f := range st.FailedVersions {
		if strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(f), "v")) == v {
			return true
		}
	}
	return false
}

// RecordFailedVersion appends version to st.FailedVersions without duplicates (bounded to maxFailedVersions).
func (st *UpdateState) RecordFailedVersion(version string) {
	v := strings.TrimSpace(version)
	if v == "" || st.IsFailedVersion(v) {
		return
	}
	st.FailedVersions = append(st.FailedVersions, v)
	if len(st.FailedVersions) > maxFailedVersions {
		st.FailedVersions = st.FailedVersions[len(st.FailedVersions)-maxFailedVersions:]
	}
}

// RolloutBucket returns a deterministic cohort bucket in [0, 99] for staged rollouts.
func RolloutBucket(installID, version string) int {
	sum := sha256.Sum256([]byte(strings.TrimSpace(installID) + ":" + strings.TrimSpace(version)))
	return int(binary.BigEndian.Uint32(sum[:4]) % 100)
}

func parseMaintenanceWindow(raw string) (startMin, endMin int, err error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0, 0, nil
	}
	left, right, ok := strings.Cut(trimmed, "-")
	if !ok {
		return 0, 0, fmt.Errorf("expected HH:MM-HH:MM (got %q)", raw)
	}
	s, err := parseClockMinutes(left)
	if err != nil {
		return 0, 0, fmt.Errorf("invalid window start %q: %w", left, err)
	}
	e, err := parseClockMinutes(right)
	if err != nil {
		return 0, 0, fmt.Errorf("invalid window end %q: %w", right, err)
	}
	if s == e {
		return 0, 0, errors.New("window start and end must differ")
	}
	return s, e, nil
}

func parseClockMinutes(raw string) (int, error) {
	hStr, mStr, ok := strings.Cut(strings.TrimSpace(raw), ":")
	if !ok || len(hStr) != 2 || len(mStr) != 2 {
		return 0, errors.New("expected HH:MM")
	}
	h, err := strconv.Atoi(hStr)
	if err != nil || h < 0 || h > 23 {
		return 0, errors.New("hour out of range 00..23")
	}
	m, err := strconv.Atoi(mStr)
	if err != nil || m < 0 || m > 59 {
		return 0, errors.New("minute out of range 00..59")
	}
	return h*60 + m, nil
}

// InMaintenanceWindow reports whether now (in local time) falls within window ("HH:MM-HH:MM").
// An empty window always returns true. Supports overnight spans such as "22:00-05:00".
func InMaintenanceWindow(window string, now time.Time) bool {
	if strings.TrimSpace(window) == "" {
		return true
	}
	startMin, endMin, err := parseMaintenanceWindow(window)
	if err != nil {
		return false
	}
	local := now.Local()
	cur := local.Hour()*60 + local.Minute()
	if startMin < endMin {
		return cur >= startMin && cur < endMin
	}
	return cur >= startMin || cur < endMin
}

// Snapshot converts UpdateState and normalized config into a redacted UpdateStatusSnapshot.
func (st UpdateState) Snapshot(cfg AutoUpdateConfig, currentVersion string) UpdateStatusSnapshot {
	state := st.LastStatus
	if st.Phase == statePendingVerify && state != stateError {
		state = statePendingVerify
	} else if state == "" {
		state = stateIdle
	}
	snap := UpdateStatusSnapshot{
		Mode:               cfg.Mode,
		Track:              cfg.Track,
		State:              state,
		CurrentVersion:     currentVersion,
		LatestVersion:      st.LatestVersion,
		LastGoodVersion:    st.LastGoodVersion,
		LastCheckAt:        st.LastCheckAt,
		LastAppliedAt:      st.LastAppliedAt,
		LastError:          st.LastError,
		FailedVersions:     slices.Clone(st.FailedVersions),
		CheckIntervalHours: cfg.CheckIntervalHours,
	}
	if st.Phase == statePendingVerify {
		snap.PendingVersion = st.ToVersion
	}
	if st.LatestVersion != "" && CompareSemVer(st.LatestVersion, currentVersion) > 0 {
		snap.UpdateAvailable = true
	}
	return snap
}

func verifyFileSHA256(path, expectedHex string) error {
	want := strings.ToLower(strings.TrimSpace(expectedHex))
	if len(want) != 64 {
		return errors.New("updater: invalid expected sha256 digest length")
	}
	// #nosec G304 -- path is the internal staged update binary created in targetDir.
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("updater: open staged binary for re-verification: %w", err)
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(f, maxUpdateBinaryBytes+1)); err != nil {
		return fmt.Errorf("updater: hash staged binary: %w", err)
	}
	got := hex.EncodeToString(h.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
		return fmt.Errorf("updater: staged binary sha256 changed before install (got %s, want %s)", got, want)
	}
	return nil
}

// RecordPendingStartup increments the crash-loop counter on boot while an update
// is in pending_verify. If CrashCount reaches maxVerifyCrashCount (3) or now has
// passed VerifyDeadline, it rolls back targetPath from BackupPath, blacklists
// ToVersion in FailedVersions, transitions Phase to rolled_back, and returns
// rolledBack=true.
func RecordPendingStartup(stateDir, targetPath string, now time.Time) (bool, UpdateState, error) {
	if strings.TrimSpace(stateDir) == "" {
		return false, UpdateState{}, nil
	}
	if _, statErr := os.Stat(stateDir); errors.Is(statErr, os.ErrNotExist) {
		return false, UpdateState{}, nil
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	lock, err := atomicfile.AcquireDirLock(filepath.Join(stateDir, updateLockFileName))
	if err != nil {
		return false, UpdateState{}, fmt.Errorf("updater: acquire state lock: %w", err)
	}
	defer closeBestEffort(lock)

	st, err := LoadUpdateState(stateDir)
	if err != nil {
		return false, UpdateState{}, err
	}
	if st.Phase != statePendingVerify {
		return false, st, nil
	}
	st.CrashCount++
	expired := !st.VerifyDeadline.IsZero() && now.After(st.VerifyDeadline)
	if st.CrashCount >= maxVerifyCrashCount || expired {
		if st.BackupPath == "" || strings.TrimSpace(targetPath) == "" {
			rbErr := errors.New("updater: cannot roll back without backup path and target path")
			st.LastError = rbErr.Error()
			saveErr := SaveUpdateState(stateDir, st)
			return false, st, errors.Join(rbErr, saveErr)
		}
		if rbErr := RollbackFromBackup(st.BackupPath, targetPath); rbErr != nil {
			st.LastError = rbErr.Error()
			saveErr := SaveUpdateState(stateDir, st)
			return false, st, fmt.Errorf("updater: pending verification rollback failed: %w", errors.Join(rbErr, saveErr))
		}
		st.RecordFailedVersion(st.ToVersion)
		st.Phase = stateRolledBack
		st.LastStatus = stateRolledBack
		st.BackupPath = ""
		if expired {
			st.LastError = "pending verification deadline exceeded; rolled back"
		} else {
			st.LastError = fmt.Sprintf("crash loop detected (%d/%d); rolled back", st.CrashCount, maxVerifyCrashCount)
		}
		if saveErr := SaveUpdateState(stateDir, st); saveErr != nil {
			return true, st, saveErr
		}
		return true, st, nil
	}
	if saveErr := SaveUpdateState(stateDir, st); saveErr != nil {
		return false, st, saveErr
	}
	return false, st, nil
}

// ConfirmPendingVerification promotes a pending_verify update to verified once
// updateStabilityDuration (60s) has elapsed since StartedAt, removing the old
// backup binary and recording LastGoodVersion.
func ConfirmPendingVerification(stateDir string, now time.Time) (UpdateState, error) {
	if strings.TrimSpace(stateDir) == "" {
		return UpdateState{}, nil
	}
	if _, statErr := os.Stat(stateDir); errors.Is(statErr, os.ErrNotExist) {
		return UpdateState{}, nil
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	lock, err := atomicfile.AcquireDirLock(filepath.Join(stateDir, updateLockFileName))
	if err != nil {
		return UpdateState{}, fmt.Errorf("updater: acquire state lock: %w", err)
	}
	defer closeBestEffort(lock)

	st, err := LoadUpdateState(stateDir)
	if err != nil {
		return UpdateState{}, err
	}
	if st.Phase != statePendingVerify {
		return st, nil
	}
	if !st.StartedAt.IsZero() && now.Sub(st.StartedAt) < updateStabilityDuration {
		return st, nil
	}
	st.LastError = ""
	if st.BackupPath != "" {
		if rmErr := os.Remove(st.BackupPath); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
			st.LastError = rmErr.Error()
		}
	}
	st.Phase = "verified"
	st.LastStatus = "verified"
	st.LastGoodVersion = st.ToVersion
	st.BackupPath = ""
	st.CrashCount = 0
	if saveErr := SaveUpdateState(stateDir, st); saveErr != nil {
		return st, saveErr
	}
	return st, nil
}
