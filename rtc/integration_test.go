package rtc

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/pion/webrtc/v4"
)

// TestPeerLoopbackDataChannel verifies end-to-end DataChannel communication
// between an offerer and answerer using pion's in-memory ICE transport.
// No network access is required.
func TestPeerLoopbackDataChannel(t *testing.T) {
	cfg := DefaultConfig()

	offerSigs := make(chan Signal, 64)
	answerSigs := make(chan Signal, 64)

	offerer, err := NewOfferer("task-loop", cfg, func(s Signal) error {
		offerSigs <- s
		return nil
	})
	if err != nil {
		t.Fatalf("NewOfferer: %v", err)
	}
	defer func() { _ = offerer.Close() }()

	answerer, err := NewAnswerer("task-loop", cfg, func(s Signal) error {
		answerSigs <- s
		return nil
	})
	if err != nil {
		t.Fatalf("NewAnswerer: %v", err)
	}
	defer func() { _ = answerer.Close() }()

	// Capture received messages on answerer side
	received := make(chan string, 32)
	answerer.OnDataChannelMessage(func(data []byte) {
		received <- string(data)
	})

	// Offerer initiates the offer
	if err := offerer.CreateOffer(); err != nil {
		t.Fatalf("CreateOffer: %v", err)
	}

	// Signal relay goroutine (simulates the server)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case sig := <-offerSigs:
				switch sig.Type {
				case SignalOffer:
					if err := answerer.HandleSignal(sig); err != nil {
						t.Logf("answerer handle offer: %v", err)
					}
					if err := answerer.CreateAnswer(); err != nil {
						t.Logf("answerer create answer: %v", err)
					}
				default:
					_ = answerer.HandleSignal(sig)
				}
			case sig := <-answerSigs:
				_ = offerer.HandleSignal(sig)
			}
		}
	}()

	// Wait for connection
	deadline := time.After(10 * time.Second)
	for !offerer.IsConnected() {
		select {
		case <-deadline:
			t.Fatal("timeout waiting for P2P connection")
		case <-time.After(50 * time.Millisecond):
		}
	}

	// Send 10 ordered messages
	for i := 0; i < 10; i++ {
		msg := fmt.Sprintf(`{"seq":%d,"content":"line %d"}`, i, i)
		if !offerer.SendData([]byte(msg)) {
			t.Fatalf("SendData failed at seq %d", i)
		}
	}

	// Verify all messages received in order
	for i := 0; i < 10; i++ {
		select {
		case raw := <-received:
			var m map[string]any
			if err := json.Unmarshal([]byte(raw), &m); err != nil {
				t.Fatalf("unmarshal received[%d]: %v", i, err)
			}
			seqF, ok := m["seq"].(float64)
			if !ok {
				t.Fatalf("expected float64 seq, got %T", m["seq"])
			}
			seq := int(seqF)
			if seq != i {
				t.Fatalf("expected seq %d, got %d", i, seq)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("timeout waiting for message %d", i)
		}
	}
}

// TestPeerSendBeforeConnected verifies that SendData returns false when the
// DataChannel has not been established yet.
func TestPeerSendBeforeConnected(t *testing.T) {
	p, err := NewOfferer("task-early", DefaultConfig(), func(_ Signal) error { return nil })
	if err != nil {
		t.Fatalf("NewOfferer: %v", err)
	}
	defer func() { _ = p.Close() }()

	if p.SendData([]byte("test")) {
		t.Fatal("expected SendData to return false before connection")
	}
	if p.IsConnected() {
		t.Fatal("expected not connected")
	}
}

// TestPeerCloseIdempotent verifies that Close can be called multiple times
// without error or panic.
func TestPeerCloseIdempotent(t *testing.T) {
	p, err := NewOfferer("task-close", DefaultConfig(), func(_ Signal) error { return nil })
	if err != nil {
		t.Fatalf("NewOfferer: %v", err)
	}

	if err := p.Close(); err != nil {
		t.Fatalf("first close: %v", err)
	}
	if err := p.Close(); err != nil {
		t.Fatalf("second close: %v", err)
	}
	if p.IsConnected() {
		t.Fatal("should not be connected after close")
	}
	if p.SendData([]byte("after-close")) {
		t.Fatal("should not send after close")
	}
}

// TestPeerHandleInvalidSignal verifies proper error handling for malformed
// or unknown signaling messages.
func TestPeerHandleInvalidSignal(t *testing.T) {
	p, err := NewOfferer("task-bad", DefaultConfig(), func(_ Signal) error { return nil })
	if err != nil {
		t.Fatalf("NewOfferer: %v", err)
	}
	defer func() { _ = p.Close() }()

	// Unknown signal type
	err = p.HandleSignal(Signal{Type: "unknown.type"})
	if err == nil {
		t.Fatal("expected error for unknown signal type")
	}

	// Invalid ICE payload
	err = p.HandleSignal(Signal{Type: SignalICE, Payload: json.RawMessage(`not-json`)})
	if err == nil {
		t.Fatal("expected error for invalid ICE payload")
	}

	// Invalid offer payload
	err = p.HandleSignal(Signal{Type: SignalOffer, Payload: json.RawMessage(`{"bad":true}`)})
	if err == nil {
		t.Fatal("expected error for invalid offer payload")
	}
}

// TestNewOffererDefaultConfig verifies that NewOfferer applies DefaultConfig
// when ICEServers is empty.
func TestNewOffererDefaultConfig(t *testing.T) {
	p, err := NewOfferer("task-def", Config{}, func(_ Signal) error { return nil })
	if err != nil {
		t.Fatalf("NewOfferer: %v", err)
	}
	defer func() { _ = p.Close() }()

	if len(p.cfg.ICEServers) == 0 {
		t.Fatal("expected default ICE servers to be applied")
	}
}

// TestNewAnswererDefaultConfig verifies that NewAnswerer applies DefaultConfig
// when ICEServers is empty.
func TestNewAnswererDefaultConfig(t *testing.T) {
	p, err := NewAnswerer("task-def", Config{}, func(_ Signal) error { return nil })
	if err != nil {
		t.Fatalf("NewAnswerer: %v", err)
	}
	defer func() { _ = p.Close() }()

	if len(p.cfg.ICEServers) == 0 {
		t.Fatal("expected default ICE servers to be applied")
	}
}

// TestManagerWithRealPeers verifies Manager operations with actual Peer instances.
func TestManagerWithRealPeers(t *testing.T) {
	m := NewManager()
	defer m.CloseAll()

	noop := func(_ Signal) error { return nil }

	p1, err := NewOfferer("task-m1", DefaultConfig(), noop)
	if err != nil {
		t.Fatalf("NewOfferer p1: %v", err)
	}
	p2, err := NewOfferer("task-m2", DefaultConfig(), noop)
	if err != nil {
		t.Fatalf("NewOfferer p2: %v", err)
	}

	m.Add("task-m1", p1)
	m.Add("task-m2", p2)

	if m.Count() != 2 {
		t.Fatalf("expected 2 peers, got %d", m.Count())
	}

	got, ok := m.Get("task-m1")
	if !ok || got != p1 {
		t.Fatal("expected to retrieve p1")
	}

	m.Remove("task-m1")
	if m.Count() != 1 {
		t.Fatalf("expected 1 peer after remove, got %d", m.Count())
	}

	m.CloseAll()
	if m.Count() != 0 {
		t.Fatalf("expected 0 after CloseAll, got %d", m.Count())
	}
}

// TestManagerAddReplacesExisting verifies that adding a Peer for an existing
// task ID closes the old Peer first.
func TestManagerAddReplacesExisting(t *testing.T) {
	m := NewManager()
	defer m.CloseAll()

	noop := func(_ Signal) error { return nil }

	p1, err := NewOfferer("task-rep", DefaultConfig(), noop)
	if err != nil {
		t.Fatalf("NewOfferer p1: %v", err)
	}
	p2, err := NewOfferer("task-rep", DefaultConfig(), noop)
	if err != nil {
		t.Fatalf("NewOfferer p2: %v", err)
	}

	m.Add("task-rep", p1)
	m.Add("task-rep", p2) // should close p1

	if m.Count() != 1 {
		t.Fatalf("expected 1 peer, got %d", m.Count())
	}

	got, ok := m.Get("task-rep")
	if !ok || got != p2 {
		t.Fatal("expected to retrieve p2")
	}

	// p1 should be closed
	p1.mu.RLock()
	closed := p1.closed
	p1.mu.RUnlock()
	if !closed {
		t.Fatal("expected p1 to be closed after replacement")
	}
}

// TestPeerCreateOfferGeneratesSignal verifies that CreateOffer sends a
// signal.offer message through the SignalSender callback.
func TestPeerCreateOfferGeneratesSignal(t *testing.T) {
	signals := make(chan Signal, 16)
	p, err := NewOfferer("task-offer", DefaultConfig(), func(s Signal) error {
		signals <- s
		return nil
	})
	if err != nil {
		t.Fatalf("NewOfferer: %v", err)
	}
	defer func() { _ = p.Close() }()

	if err := p.CreateOffer(); err != nil {
		t.Fatalf("CreateOffer: %v", err)
	}

	// Should receive at least the offer signal
	timeout := time.After(2 * time.Second)
	for {
		select {
		case sig := <-signals:
			if sig.Type == SignalOffer {
				if sig.TaskID != "task-offer" {
					t.Fatalf("expected task_id 'task-offer', got %q", sig.TaskID)
				}
				// Verify payload contains SDP
				var sdp webrtc.SessionDescription
				if err := json.Unmarshal(sig.Payload, &sdp); err != nil {
					t.Fatalf("unmarshal SDP: %v", err)
				}
				if sdp.Type != webrtc.SDPTypeOffer {
					t.Fatalf("expected SDP type offer, got %s", sdp.Type)
				}
				return // success
			}
			// ICE candidates may arrive before offer in channel, skip them
		case <-timeout:
			t.Fatal("timeout waiting for offer signal")
		}
	}
}

func TestPeerAnswerer_HandlerBeforeConnectAndCloseNoDeadlock(t *testing.T) {
	cfg := DefaultConfig()
	offerSigs := make(chan Signal, 64)
	answerSigs := make(chan Signal, 64)

	offerer, err := NewOfferer("task-order", cfg, func(s Signal) error {
		offerSigs <- s
		return nil
	})
	if err != nil {
		t.Fatalf("NewOfferer: %v", err)
	}
	defer func() { _ = offerer.Close() }()

	answerer, err := NewAnswerer("task-order", cfg, func(s Signal) error {
		answerSigs <- s
		return nil
	})
	if err != nil {
		t.Fatalf("NewAnswerer: %v", err)
	}
	defer func() { _ = answerer.Close() }()

	opened := make(chan struct{})
	answerer.SetOnConnected(func() {
		close(opened)
	})
	received := make(chan string, 4)
	answerer.OnDataChannelMessage(func(data []byte) {
		received <- string(data)
	})

	if err := offerer.CreateOffer(); err != nil {
		t.Fatalf("CreateOffer: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case sig := <-offerSigs:
				switch sig.Type {
				case SignalOffer:
					_ = answerer.HandleSignal(sig)
					_ = answerer.CreateAnswer()
				default:
					_ = answerer.HandleSignal(sig)
				}
			case sig := <-answerSigs:
				_ = offerer.HandleSignal(sig)
			}
		}
	}()

	select {
	case <-opened:
	case <-time.After(10 * time.Second):
		t.Fatal("timeout waiting for answerer SetOnConnected")
	}

	deadline := time.After(5 * time.Second)
	for !offerer.IsConnected() {
		select {
		case <-deadline:
			t.Fatal("timeout waiting for offerer IsConnected")
		case <-time.After(20 * time.Millisecond):
		}
	}

	if !offerer.SendData([]byte("ping")) {
		t.Fatal("expected offerer.SendData to succeed")
	}
	select {
	case msg := <-received:
		if msg != "ping" {
			t.Fatalf("got %q, want ping", msg)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timeout waiting for message")
	}
}
