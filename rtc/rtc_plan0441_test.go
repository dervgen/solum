package rtc

import (
	"testing"
	"time"
)

func TestPeerRejectsNilSignalSenderAndMismatchedTaskIDAndEnforcesICETimeout(t *testing.T) {
	t.Parallel()

	if _, err := NewOfferer("t1", DefaultConfig(), nil); err == nil {
		t.Fatal("expected NewOfferer(nil sendSignal) to fail")
	}
	if _, err := NewAnswerer("t1", DefaultConfig(), nil); err == nil {
		t.Fatal("expected NewAnswerer(nil sendSignal) to fail")
	}

	disconnected := make(chan struct{}, 1)
	cfg := DefaultConfig()
	cfg.ICETimeout = 120 * time.Millisecond
	peer, err := NewOfferer("task-a", cfg, func(_ Signal) error { return nil })
	if err != nil {
		t.Fatalf("NewOfferer: %v", err)
	}
	defer func() { _ = peer.Close() }()
	peer.SetOnDisconnected(func() {
		select {
		case disconnected <- struct{}{}:
		default:
		}
	})

	if err := peer.HandleSignal(Signal{Type: SignalAnswer, TaskID: "task-other", Payload: []byte(`{}`)}); err == nil {
		t.Fatal("expected HandleSignal to reject mismatched TaskID")
	}
	if err := peer.CreateOffer(); err != nil {
		t.Fatalf("CreateOffer: %v", err)
	}

	select {
	case <-disconnected:
	case <-time.After(2 * time.Second):
		t.Fatal("expected ICETimeout to trigger OnDisconnected")
	}

	if err := peer.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := peer.HandleSignal(Signal{Type: SignalAnswer, TaskID: "task-a", Payload: []byte(`{}`)}); err == nil {
		t.Fatal("expected HandleSignal to reject signals after Close")
	}
}
