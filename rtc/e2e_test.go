//go:build e2e

package rtc

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestE2EFullFlow simulates the complete lifecycle:
// 1. Create offerer + answerer
// 2. Exchange signals via channels (simulating server relay)
// 3. Send 100 ordered task.output messages
// 4. Verify all received in order
// 5. Close and verify resource cleanup
func TestE2EFullFlow(t *testing.T) {
	cfg := DefaultConfig()

	offerSigs := make(chan Signal, 128)
	answerSigs := make(chan Signal, 128)

	offerer, err := NewOfferer("task-e2e", cfg, func(s Signal) error {
		offerSigs <- s
		return nil
	})
	if err != nil {
		t.Fatalf("NewOfferer: %v", err)
	}
	defer offerer.Close()

	answerer, err := NewAnswerer("task-e2e", cfg, func(s Signal) error {
		answerSigs <- s
		return nil
	})
	if err != nil {
		t.Fatalf("NewAnswerer: %v", err)
	}
	defer answerer.Close()

	received := make(chan string, 128)
	answerer.OnDataChannelMessage(func(data []byte) {
		received <- string(data)
	})

	if err := offerer.CreateOffer(); err != nil {
		t.Fatalf("CreateOffer: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// Signal relay
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case sig := <-offerSigs:
				if sig.Type == SignalOffer {
					_ = answerer.HandleSignal(sig)
					_ = answerer.CreateAnswer()
				} else {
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
			t.Fatal("timeout waiting for connection")
		case <-time.After(50 * time.Millisecond):
		}
	}

	// Send 100 messages
	msgCount := 100
	for i := 0; i < msgCount; i++ {
		msg := fmt.Sprintf(`{"type":"task.output","seq":%d,"content":"output line %d"}`, i, i)
		if !offerer.SendData([]byte(msg)) {
			t.Fatalf("SendData failed at seq %d", i)
		}
	}

	// Verify all received in order
	for i := 0; i < msgCount; i++ {
		select {
		case raw := <-received:
			var m map[string]any
			if err := json.Unmarshal([]byte(raw), &m); err != nil {
				t.Fatalf("unmarshal message %d: %v", i, err)
			}
			seq := int(m["seq"].(float64))
			if seq != i {
				t.Fatalf("expected seq %d, got %d", i, seq)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("timeout waiting for message %d of %d", i, msgCount)
		}
	}

	// Close and verify cleanup
	if err := offerer.Close(); err != nil {
		t.Fatalf("offerer close: %v", err)
	}
	if offerer.IsConnected() {
		t.Fatal("offerer should not be connected after close")
	}
	if err := answerer.Close(); err != nil {
		t.Fatalf("answerer close: %v", err)
	}
}

// TestE2EConcurrentTasks creates 5 simultaneous offerer-answerer Peer pairs
// managed by a single Manager, to verify concurrency safety.
func TestE2EConcurrentTasks(t *testing.T) {
	cfg := DefaultConfig()
	m := NewManager()
	defer m.CloseAll()

	const taskCount = 5
	var wg sync.WaitGroup
	var totalReceived atomic.Int64

	for i := 0; i < taskCount; i++ {
		taskID := fmt.Sprintf("task-concurrent-%d", i)
		wg.Add(1)

		go func(taskID string) {
			defer wg.Done()

			offerSigs := make(chan Signal, 64)
			answerSigs := make(chan Signal, 64)

			offerer, err := NewOfferer(taskID, cfg, func(s Signal) error {
				offerSigs <- s
				return nil
			})
			if err != nil {
				t.Errorf("%s: NewOfferer: %v", taskID, err)
				return
			}
			m.Add(taskID, offerer)

			answerer, err := NewAnswerer(taskID, cfg, func(s Signal) error {
				answerSigs <- s
				return nil
			})
			if err != nil {
				t.Errorf("%s: NewAnswerer: %v", taskID, err)
				return
			}
			defer answerer.Close()

			received := make(chan string, 32)
			answerer.OnDataChannelMessage(func(data []byte) {
				received <- string(data)
			})

			_ = offerer.CreateOffer()

			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()

			go func() {
				for {
					select {
					case <-ctx.Done():
						return
					case sig := <-offerSigs:
						if sig.Type == SignalOffer {
							_ = answerer.HandleSignal(sig)
							_ = answerer.CreateAnswer()
						} else {
							_ = answerer.HandleSignal(sig)
						}
					case sig := <-answerSigs:
						_ = offerer.HandleSignal(sig)
					}
				}
			}()

			deadline := time.After(10 * time.Second)
			for !offerer.IsConnected() {
				select {
				case <-deadline:
					t.Errorf("%s: timeout waiting for connection", taskID)
					return
				case <-time.After(50 * time.Millisecond):
				}
			}

			// Send 10 messages per task
			for j := 0; j < 10; j++ {
				msg := fmt.Sprintf(`{"task":"%s","seq":%d}`, taskID, j)
				if !offerer.SendData([]byte(msg)) {
					t.Errorf("%s: SendData failed at seq %d", taskID, j)
					return
				}
			}

			for j := 0; j < 10; j++ {
				select {
				case <-received:
					totalReceived.Add(1)
				case <-time.After(5 * time.Second):
					t.Errorf("%s: timeout at message %d", taskID, j)
					return
				}
			}
		}(taskID)
	}

	wg.Wait()

	expectedTotal := int64(taskCount * 10)
	if totalReceived.Load() != expectedTotal {
		t.Fatalf("expected %d total received messages, got %d", expectedTotal, totalReceived.Load())
	}
}

// TestE2EReconnectAfterClose verifies that a new Peer can be created for the
// same task ID after closing the previous one.
func TestE2EReconnectAfterClose(t *testing.T) {
	cfg := DefaultConfig()
	m := NewManager()
	defer m.CloseAll()

	noop := func(s Signal) error { return nil }

	// First connection
	p1, err := NewOfferer("task-reconnect", cfg, noop)
	if err != nil {
		t.Fatalf("NewOfferer p1: %v", err)
	}
	m.Add("task-reconnect", p1)

	// Close it
	m.Remove("task-reconnect")
	if m.Count() != 0 {
		t.Fatalf("expected 0 after remove, got %d", m.Count())
	}

	// Second connection for same task
	p2, err := NewOfferer("task-reconnect", cfg, noop)
	if err != nil {
		t.Fatalf("NewOfferer p2: %v", err)
	}
	m.Add("task-reconnect", p2)

	if m.Count() != 1 {
		t.Fatalf("expected 1, got %d", m.Count())
	}

	got, ok := m.Get("task-reconnect")
	if !ok || got != p2 {
		t.Fatal("expected to retrieve p2")
	}
}
