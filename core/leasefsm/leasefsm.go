// Package leasefsm implements a thread-safe lease lifecycle and 5-signal hysteresis
// idle-release state machine with zero external dependencies.
package leasefsm

import (
	"errors"
	"fmt"
	"sync"
	"time"
)

// State represents the current lifecycle phase of a compute lease.
type State string

// Lease lifecycle states.
const (
	StateProvisioning  State = "provisioning"
	StateActive        State = "active"
	StateIdleCandidate State = "idle_candidate"
	StateDraining      State = "draining"
	StateSalvaging     State = "salvaging"
	StateReleasing     State = "releasing"
	StateReleased      State = "released"
	StateProtected     State = "protected"
)

// ErrLeaseProtected is returned when attempting to drain or release a protected lease.
var ErrLeaseProtected = errors.New("leasefsm: lease is protected from automatic or manual release")

// Signals captures the 5 utilization indicators evaluated at each hysteresis tick.
type Signals struct {
	CPUPercent        float64 `json:"cpu_percent"`
	GPUUtilPercent    float64 `json:"gpu_util_percent"`
	DiskIOPS          float64 `json:"disk_iops"`
	ActiveWorktrees   int     `json:"active_worktrees"`
	ActiveConnections int     `json:"active_connections"`
}

// Thresholds configures when a lease is considered idle and how many consecutive
// idle samples are required before entering draining.
type Thresholds struct {
	MaxCPUPercent           float64       `json:"max_cpu_percent"`
	MaxGPUUtilPercent       float64       `json:"max_gpu_util_percent"`
	MaxDiskIOPS             float64       `json:"max_disk_iops"`
	IdleWindow              time.Duration `json:"idle_window"`
	RequiredConsecutiveIdle int           `json:"required_consecutive_idle"`
}

// DefaultThresholds returns conservative hysteresis defaults for idle auto-release.
func DefaultThresholds() Thresholds {
	return Thresholds{
		MaxCPUPercent:           5.0,
		MaxGPUUtilPercent:       3.0,
		MaxDiskIOPS:             50.0,
		IdleWindow:              15 * time.Minute,
		RequiredConsecutiveIdle: 3,
	}
}

// Transition records a single immutable state transition in the machine history.
type Transition struct {
	Timestamp time.Time `json:"timestamp"`
	From      State     `json:"from"`
	To        State     `json:"to"`
	Reason    string    `json:"reason"`
}

// Machine tracks lease state and hysteresis idle evaluation safely across goroutines.
type Machine struct {
	idleSince       time.Time
	state           State
	history         []Transition
	thresholds      Thresholds
	consecutiveIdle int
	mu              sync.Mutex
}

// New creates a new Machine starting in initialState (defaults to StateActive when empty).
func New(initialState State, thresholds Thresholds) *Machine {
	if initialState == "" {
		initialState = StateActive
	}
	if thresholds.RequiredConsecutiveIdle <= 0 {
		thresholds.RequiredConsecutiveIdle = DefaultThresholds().RequiredConsecutiveIdle
	}
	return &Machine{
		state:      initialState,
		thresholds: thresholds,
	}
}

// State returns the current lifecycle state.
func (m *Machine) State() State {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.state
}

// History returns a copy of all recorded transitions.
func (m *Machine) History() []Transition {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Transition, len(m.history))
	copy(out, m.history)
	return out
}

// MarkProtected locks the lease in StateProtected so automated reapers cannot touch it.
func (m *Machine) MarkProtected(now time.Time, reason string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.state == StateProtected {
		return
	}
	m.transitionLocked(now, StateProtected, reason)
	m.consecutiveIdle = 0
	m.idleSince = time.Time{}
}

// Activate transitions a provisioning lease into StateActive.
func (m *Machine) Activate(now time.Time, reason string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.state == StateReleased {
		return errors.New("leasefsm: cannot activate released lease")
	}
	if m.state == StateProtected {
		return ErrLeaseProtected
	}
	m.transitionLocked(now, StateActive, reason)
	m.consecutiveIdle = 0
	m.idleSince = time.Time{}
	return nil
}

// IsIdle checks whether all 5 signals fall below the configured idle ceilings.
func (t Thresholds) IsIdle(sig Signals) bool {
	return sig.CPUPercent <= t.MaxCPUPercent &&
		sig.GPUUtilPercent <= t.MaxGPUUtilPercent &&
		sig.DiskIOPS <= t.MaxDiskIOPS &&
		sig.ActiveWorktrees == 0 &&
		sig.ActiveConnections == 0
}

// Evaluate applies a 5-signal telemetry sample and returns the resulting transition (if any).
func (m *Machine) Evaluate(now time.Time, sig Signals) (Transition, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.state != StateActive && m.state != StateIdleCandidate {
		return Transition{}, false
	}

	if !m.thresholds.IsIdle(sig) {
		m.consecutiveIdle = 0
		m.idleSince = time.Time{}
		if m.state == StateIdleCandidate {
			tr := m.transitionLocked(now, StateActive, "activity resumed")
			return tr, true
		}
		return Transition{}, false
	}

	m.consecutiveIdle++
	if m.idleSince.IsZero() {
		m.idleSince = now
	}

	if m.state == StateActive {
		tr := m.transitionLocked(now, StateIdleCandidate, "idle signals detected")
		return tr, true
	}

	windowSatisfied := m.thresholds.IdleWindow <= 0 || now.Sub(m.idleSince) >= m.thresholds.IdleWindow
	if m.consecutiveIdle >= m.thresholds.RequiredConsecutiveIdle && windowSatisfied {
		tr := m.transitionLocked(now, StateDraining, fmt.Sprintf("idle for %d consecutive samples", m.consecutiveIdle))
		return tr, true
	}
	return Transition{}, false
}

// BeginSalvage transitions a draining or active lease into StateSalvaging before reaping.
func (m *Machine) BeginSalvage(now time.Time, reason string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.state == StateProtected {
		return ErrLeaseProtected
	}
	if m.state == StateReleased {
		return errors.New("leasefsm: lease already released")
	}
	m.transitionLocked(now, StateSalvaging, reason)
	return nil
}

// BeginRelease transitions into StateReleasing (refused when protected).
func (m *Machine) BeginRelease(now time.Time, reason string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.state == StateProtected {
		return ErrLeaseProtected
	}
	if m.state == StateReleased {
		return nil
	}
	m.transitionLocked(now, StateReleasing, reason)
	return nil
}

// CompleteRelease marks the lease permanently released.
func (m *Machine) CompleteRelease(now time.Time, reason string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.state == StateProtected {
		return ErrLeaseProtected
	}
	m.transitionLocked(now, StateReleased, reason)
	return nil
}

func (m *Machine) transitionLocked(now time.Time, to State, reason string) Transition {
	tr := Transition{
		Timestamp: now.UTC(),
		From:      m.state,
		To:        to,
		Reason:    reason,
	}
	m.state = to
	m.history = append(m.history, tr)
	return tr
}
