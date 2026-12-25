package rtc

import (
	"log/slog"
	"sync"
)

// Manager tracks active [Peer] connections keyed by task ID.
// It is safe for concurrent use.
type Manager struct {
	peers map[string]*Peer
	mu    sync.RWMutex
}

// NewManager creates a Manager with no active peers.
func NewManager() *Manager {
	return &Manager{peers: make(map[string]*Peer)}
}

// Add registers a Peer for the given task ID. If a Peer already exists for
// that task, the old one is closed after releasing the manager lock.
func (m *Manager) Add(taskID string, p *Peer) {
	m.mu.Lock()
	old := m.peers[taskID]
	m.peers[taskID] = p
	m.mu.Unlock()

	if old != nil && old != p {
		if closeErr := old.Close(); closeErr != nil {
			slog.Warn("rtc manager close replaced peer failed", "task_id", taskID, "error", closeErr)
		}
	}
}

// Get returns the Peer for the given task ID, or nil and false if not found.
func (m *Manager) Get(taskID string) (*Peer, bool) {
	m.mu.RLock()
	p, ok := m.peers[taskID]
	m.mu.RUnlock()
	return p, ok
}

// Remove closes and removes the Peer for the given task ID. It is a no-op
// if no Peer exists for that task.
func (m *Manager) Remove(taskID string) {
	m.mu.Lock()
	p, ok := m.peers[taskID]
	if ok {
		delete(m.peers, taskID)
	}
	m.mu.Unlock()

	if ok && p != nil {
		if closeErr := p.Close(); closeErr != nil {
			slog.Warn("rtc manager close removed peer failed", "task_id", taskID, "error", closeErr)
		}
	}
}

// CloseAll closes and removes all active peers.
func (m *Manager) CloseAll() {
	m.mu.Lock()
	peers := make([]*Peer, 0, len(m.peers))
	for id, p := range m.peers {
		if p != nil {
			peers = append(peers, p)
		}
		delete(m.peers, id)
	}
	m.mu.Unlock()

	for _, p := range peers {
		if closeErr := p.Close(); closeErr != nil {
			slog.Warn("rtc manager close peer failed", "error", closeErr)
		}
	}
}

// Count returns the number of active peers.
func (m *Manager) Count() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.peers)
}
