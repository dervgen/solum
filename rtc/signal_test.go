package rtc

import (
	"encoding/json"
	"testing"
)

func TestSignalMarshalRoundtrip(t *testing.T) {
	sig := Signal{
		Type:    SignalOffer,
		TaskID:  "task-123",
		Payload: json.RawMessage(`{"sdp":"v=0...","type":"offer"}`),
	}

	data, err := json.Marshal(sig)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	var decoded Signal
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if decoded.Type != SignalOffer {
		t.Fatalf("expected type %q, got %q", SignalOffer, decoded.Type)
	}
	if decoded.TaskID != "task-123" {
		t.Fatalf("expected task_id 'task-123', got %q", decoded.TaskID)
	}
	if string(decoded.Payload) != `{"sdp":"v=0...","type":"offer"}` {
		t.Fatalf("unexpected payload: %s", decoded.Payload)
	}
}

func TestSignalEmptyPayload(t *testing.T) {
	sig := Signal{Type: SignalState, TaskID: "task-456"}
	data, err := json.Marshal(sig)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	var decoded Signal
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if decoded.Type != SignalState {
		t.Fatalf("expected type %q, got %q", SignalState, decoded.Type)
	}
	if decoded.Payload != nil {
		t.Fatalf("expected nil payload, got %s", decoded.Payload)
	}
}

func TestSignalConstants(t *testing.T) {
	// Verify constants have expected values for protocol compatibility
	cases := []struct {
		name     string
		constant string
		expected string
	}{
		{"SignalOffer", SignalOffer, "signal.offer"},
		{"SignalAnswer", SignalAnswer, "signal.answer"},
		{"SignalICE", SignalICE, "signal.ice"},
		{"SignalState", SignalState, "signal.state"},
		{"StateConnected", StateConnected, "connected"},
		{"StateFailed", StateFailed, "failed"},
		{"StateDisconnected", StateDisconnected, "disconnected"},
	}

	for _, tc := range cases {
		if tc.constant != tc.expected {
			t.Fatalf("%s: expected %q, got %q", tc.name, tc.expected, tc.constant)
		}
	}
}

func TestDefaultConfig(t *testing.T) {
	cfg := DefaultConfig()
	if len(cfg.ICEServers) == 0 {
		t.Fatal("expected default ICE servers")
	}
	if cfg.ICETimeout == 0 {
		t.Fatal("expected non-zero ICE timeout")
	}
	if !cfg.Ordered {
		t.Fatal("expected ordered=true by default")
	}

	// Verify webrtcConfig conversion
	wrtcCfg := cfg.webrtcConfig()
	if len(wrtcCfg.ICEServers) != len(cfg.ICEServers) {
		t.Fatalf("expected %d ICE servers, got %d", len(cfg.ICEServers), len(wrtcCfg.ICEServers))
	}
}

func TestConfigEmptyICEServers(t *testing.T) {
	cfg := Config{}
	wrtcCfg := cfg.webrtcConfig()
	if len(wrtcCfg.ICEServers) != 0 {
		t.Fatalf("expected 0 ICE servers for empty config, got %d", len(wrtcCfg.ICEServers))
	}
}

func TestManagerAddGetRemoveCount(t *testing.T) {
	m := NewManager()
	if m.Count() != 0 {
		t.Fatalf("expected 0, got %d", m.Count())
	}

	// Directly insert test entries (real Peer creation tested in integration)
	m.mu.Lock()
	m.peers["t1"] = &Peer{taskID: "t1", closed: true}
	m.peers["t2"] = &Peer{taskID: "t2", closed: true}
	m.mu.Unlock()

	if m.Count() != 2 {
		t.Fatalf("expected 2, got %d", m.Count())
	}

	if _, ok := m.Get("t1"); !ok {
		t.Fatal("expected to find t1")
	}
	if _, ok := m.Get("t2"); !ok {
		t.Fatal("expected to find t2")
	}
	if _, ok := m.Get("nonexistent"); ok {
		t.Fatal("should not find nonexistent peer")
	}

	m.Remove("t1")
	if m.Count() != 1 {
		t.Fatalf("expected 1 after remove, got %d", m.Count())
	}

	m.CloseAll()
	if m.Count() != 0 {
		t.Fatalf("expected 0 after CloseAll, got %d", m.Count())
	}
}

func TestManagerRemoveNonexistent(_ *testing.T) {
	m := NewManager()
	// Should not panic
	m.Remove("does-not-exist")
}

func TestManagerCloseAllEmpty(t *testing.T) {
	m := NewManager()
	// Should not panic
	m.CloseAll()
	if m.Count() != 0 {
		t.Fatalf("expected 0, got %d", m.Count())
	}
}
