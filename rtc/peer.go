package rtc

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/pion/webrtc/v4"
)

// SignalSender is a callback used to send signaling messages through the
// relay server's WebSocket connection. Implementations must be safe for
// concurrent use.
type SignalSender func(signal Signal) error

// Peer manages a single WebRTC PeerConnection with a DataChannel for
// streaming task output between a worker and a mobile client.
//
// A Peer is created in one of two roles:
//   - Offerer ([NewOfferer]): creates the DataChannel and initiates the offer.
//   - Answerer ([NewAnswerer]): waits for the remote DataChannel.
const signalKeyStatus = "status"

// Peer represents a single WebRTC peer connection and data channel for one task.
//
// A Peer is created in one of two roles:
//   - Offerer ([NewOfferer]): creates the DataChannel and initiates the offer.
//   - Answerer ([NewAnswerer]): waits for the remote DataChannel.
type Peer struct {
	pc             *webrtc.PeerConnection
	dc             *webrtc.DataChannel
	sendSignal     SignalSender
	OnConnected    func()
	OnDisconnected func()
	onMessage      func(data []byte)
	iceTimer       *time.Timer
	taskID         string
	cfg            Config
	mu             sync.RWMutex
	connected      bool
	closed         bool
}

// SetOnConnected safely sets the callback invoked when the DataChannel opens.
func (p *Peer) SetOnConnected(fn func()) {
	p.mu.Lock()
	p.OnConnected = fn
	p.mu.Unlock()
}

// SetOnDisconnected safely sets the callback invoked when the peer disconnects or fails.
func (p *Peer) SetOnDisconnected(fn func()) {
	p.mu.Lock()
	p.OnDisconnected = fn
	p.mu.Unlock()
}

// NewOfferer creates a Peer in the offerer role (Worker side).
// It creates a DataChannel named "task-output" and sets up ICE and
// connection state callbacks. Call [Peer.CreateOffer] to initiate
// the signaling handshake.
func NewOfferer(taskID string, cfg Config, sendSignal SignalSender) (*Peer, error) {
	if sendSignal == nil {
		return nil, errors.New("rtc: sendSignal callback is required")
	}
	if len(cfg.ICEServers) == 0 {
		cfg.ICEServers = DefaultConfig().ICEServers
	}
	if cfg.ICETimeout <= 0 {
		cfg.ICETimeout = DefaultConfig().ICETimeout
	}

	pc, err := webrtc.NewPeerConnection(cfg.webrtcConfig())
	if err != nil {
		return nil, fmt.Errorf("rtc: create peer connection: %w", err)
	}

	ordered := cfg.Ordered
	dc, err := pc.CreateDataChannel("task-output", &webrtc.DataChannelInit{
		Ordered: &ordered,
	})
	if err != nil {
		_ = pc.Close()
		return nil, fmt.Errorf("rtc: create data channel: %w", err)
	}

	p := &Peer{
		taskID:     taskID,
		cfg:        cfg,
		pc:         pc,
		dc:         dc,
		sendSignal: sendSignal,
	}

	p.setupOffererCallbacks()
	return p, nil
}

// NewAnswerer creates a Peer in the answerer role. This is primarily used
// for Go-side integration tests. The Flutter mobile client implements the
// answerer role using flutter_webrtc instead.
func NewAnswerer(taskID string, cfg Config, sendSignal SignalSender) (*Peer, error) {
	if sendSignal == nil {
		return nil, errors.New("rtc: sendSignal callback is required")
	}
	if len(cfg.ICEServers) == 0 {
		cfg.ICEServers = DefaultConfig().ICEServers
	}
	if cfg.ICETimeout <= 0 {
		cfg.ICETimeout = DefaultConfig().ICETimeout
	}

	pc, err := webrtc.NewPeerConnection(cfg.webrtcConfig())
	if err != nil {
		return nil, fmt.Errorf("rtc: create peer connection: %w", err)
	}

	p := &Peer{
		taskID:     taskID,
		cfg:        cfg,
		pc:         pc,
		sendSignal: sendSignal,
	}

	// Answerer receives the DataChannel created by the offerer.
	pc.OnDataChannel(func(dc *webrtc.DataChannel) {
		p.attachAnswererDataChannel(dc)
	})

	p.setupICECallback()
	p.setupConnectionStateCallback()
	return p, nil
}

func (p *Peer) attachAnswererDataChannel(dc *webrtc.DataChannel) {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		_ = dc.Close()
		return
	}
	p.dc = dc
	p.mu.Unlock()

	dc.OnOpen(func() {
		slog.Info("rtc answerer DataChannel opened", "task_id", p.taskID)
		p.stopICETimer()
		p.mu.Lock()
		p.connected = true
		onConnected := p.OnConnected
		p.mu.Unlock()
		if onConnected != nil {
			onConnected()
		}
	})
	dc.OnClose(func() {
		p.mu.Lock()
		p.connected = false
		p.mu.Unlock()
	})
	dc.OnMessage(func(msg webrtc.DataChannelMessage) {
		p.mu.RLock()
		handler := p.onMessage
		p.mu.RUnlock()
		if handler != nil {
			handler(msg.Data)
		}
	})
}

func (p *Peer) setupOffererCallbacks() {
	p.setupICECallback()
	p.setupConnectionStateCallback()

	p.dc.OnOpen(func() {
		slog.Info("rtc offerer DataChannel opened", "task_id", p.taskID)
		p.stopICETimer()
		p.mu.Lock()
		p.connected = true
		onConnected := p.OnConnected
		p.mu.Unlock()
		if onConnected != nil {
			onConnected()
		}
	})
	p.dc.OnClose(func() {
		p.mu.Lock()
		p.connected = false
		p.mu.Unlock()
	})
	p.dc.OnMessage(func(msg webrtc.DataChannelMessage) {
		p.mu.RLock()
		handler := p.onMessage
		p.mu.RUnlock()
		if handler != nil {
			handler(msg.Data)
		}
	})
}

func (p *Peer) startICETimer() {
	if p.cfg.ICETimeout <= 0 {
		return
	}
	p.mu.Lock()
	if p.closed || p.connected || p.iceTimer != nil {
		p.mu.Unlock()
		return
	}
	p.iceTimer = time.AfterFunc(p.cfg.ICETimeout, func() {
		p.mu.Lock()
		if p.closed || p.connected {
			p.mu.Unlock()
			return
		}
		onDisconnected := p.OnDisconnected
		p.mu.Unlock()
		slog.Warn("rtc ICE handshake timed out", "task_id", p.taskID, "timeout", p.cfg.ICETimeout)
		p.sendStateSignal(StateFailed)
		if onDisconnected != nil {
			onDisconnected()
		}
	})
	p.mu.Unlock()
}

func (p *Peer) stopICETimer() {
	p.mu.Lock()
	if p.iceTimer != nil {
		p.iceTimer.Stop()
		p.iceTimer = nil
	}
	p.mu.Unlock()
}

func (p *Peer) setupICECallback() {
	p.pc.OnICECandidate(func(c *webrtc.ICECandidate) {
		if c == nil {
			return // Gathering complete
		}
		payload, err := json.Marshal(c.ToJSON())
		if err != nil {
			slog.Warn("rtc marshal ICE candidate failed", "task_id", p.taskID, "error", err)
			return
		}
		if sendErr := p.sendSignal(Signal{
			Type:    SignalICE,
			TaskID:  p.taskID,
			Payload: payload,
		}); sendErr != nil {
			slog.Warn("rtc send ICE signal failed", "task_id", p.taskID, "error", sendErr)
		}
	})
}

func (p *Peer) sendStateSignal(status string) {
	payload, err := json.Marshal(map[string]string{signalKeyStatus: status})
	if err != nil {
		slog.Warn("rtc marshal state signal failed", "task_id", p.taskID, "status", status, "error", err)
		return
	}
	if sendErr := p.sendSignal(Signal{Type: SignalState, TaskID: p.taskID, Payload: payload}); sendErr != nil {
		slog.Warn("rtc send state signal failed", "task_id", p.taskID, "status", status, "error", sendErr)
	}
}

func (p *Peer) setupConnectionStateCallback() {
	p.pc.OnConnectionStateChange(func(state webrtc.PeerConnectionState) {
		slog.Debug("rtc peer state changed", "task_id", p.taskID, "state", state.String())
		switch state {
		case webrtc.PeerConnectionStateConnected:
			p.stopICETimer()
			p.sendStateSignal(StateConnected)

		case webrtc.PeerConnectionStateFailed:
			p.mu.Lock()
			p.connected = false
			onDisconnected := p.OnDisconnected
			p.mu.Unlock()
			p.sendStateSignal(StateFailed)
			if onDisconnected != nil {
				onDisconnected()
			}

		case webrtc.PeerConnectionStateDisconnected:
			p.mu.Lock()
			p.connected = false
			onDisconnected := p.OnDisconnected
			p.mu.Unlock()
			p.sendStateSignal(StateDisconnected)
			if onDisconnected != nil {
				onDisconnected()
			}
		}
	})
}

// CreateOffer generates an SDP offer and sends it via the signaling channel.
func (p *Peer) CreateOffer() error {
	offer, err := p.pc.CreateOffer(nil)
	if err != nil {
		return fmt.Errorf("rtc: create offer: %w", err)
	}
	if setErr := p.pc.SetLocalDescription(offer); setErr != nil {
		return fmt.Errorf("rtc: set local description: %w", setErr)
	}
	payload, err := json.Marshal(offer)
	if err != nil {
		return fmt.Errorf("rtc: marshal offer: %w", err)
	}
	p.startICETimer()
	return p.sendSignal(Signal{Type: SignalOffer, TaskID: p.taskID, Payload: payload})
}

// CreateAnswer generates an SDP answer and sends it via the signaling channel.
// This should be called by the answerer after receiving and handling an offer.
func (p *Peer) CreateAnswer() error {
	answer, err := p.pc.CreateAnswer(nil)
	if err != nil {
		return fmt.Errorf("rtc: create answer: %w", err)
	}
	if setErr := p.pc.SetLocalDescription(answer); setErr != nil {
		return fmt.Errorf("rtc: set local description: %w", setErr)
	}
	payload, err := json.Marshal(answer)
	if err != nil {
		return fmt.Errorf("rtc: marshal answer: %w", err)
	}
	p.startICETimer()
	return p.sendSignal(Signal{Type: SignalAnswer, TaskID: p.taskID, Payload: payload})
}

// HandleSignal processes an incoming signaling message from the remote peer.
// It handles SDP offers, answers, and ICE candidates.
func (p *Peer) HandleSignal(sig Signal) error {
	p.mu.RLock()
	closed := p.closed
	p.mu.RUnlock()
	if closed {
		return errors.New("rtc: peer is closed")
	}
	if sig.TaskID != "" && sig.TaskID != p.taskID {
		return fmt.Errorf("rtc: signal task_id %q does not match peer task_id %q", sig.TaskID, p.taskID)
	}
	switch sig.Type {
	case SignalOffer:
		var sdp webrtc.SessionDescription
		if err := json.Unmarshal(sig.Payload, &sdp); err != nil {
			return fmt.Errorf("rtc: unmarshal offer: %w", err)
		}
		return p.pc.SetRemoteDescription(sdp)

	case SignalAnswer:
		var sdp webrtc.SessionDescription
		if err := json.Unmarshal(sig.Payload, &sdp); err != nil {
			return fmt.Errorf("rtc: unmarshal answer: %w", err)
		}
		return p.pc.SetRemoteDescription(sdp)

	case SignalICE:
		var candidate webrtc.ICECandidateInit
		if err := json.Unmarshal(sig.Payload, &candidate); err != nil {
			return fmt.Errorf("rtc: unmarshal ICE candidate: %w", err)
		}
		return p.pc.AddICECandidate(candidate)

	default:
		return fmt.Errorf("rtc: unknown signal type: %s", sig.Type)
	}
}

// SendData sends a message through the DataChannel. It returns true if the
// data was sent successfully, false if the channel is not ready or closed.
func (p *Peer) SendData(data []byte) bool {
	p.mu.RLock()
	ok := p.connected && !p.closed
	dc := p.dc
	p.mu.RUnlock()

	if !ok || dc == nil || dc.ReadyState() != webrtc.DataChannelStateOpen {
		return false
	}
	return dc.Send(data) == nil
}

// IsConnected reports whether the DataChannel is open and usable.
func (p *Peer) IsConnected() bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.connected && !p.closed
}

// Close shuts down the PeerConnection and DataChannel. It is safe to call
// multiple times. Locks are released before closing Pion handles so callbacks
// firing synchronously on teardown cannot deadlock on p.mu.
func (p *Peer) Close() error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil
	}
	p.closed = true
	p.connected = false
	if p.iceTimer != nil {
		p.iceTimer.Stop()
		p.iceTimer = nil
	}
	dc := p.dc
	pc := p.pc
	p.mu.Unlock()

	if dc != nil {
		_ = dc.Close()
	}
	if pc != nil {
		return pc.Close()
	}
	return nil
}

// OnDataChannelMessage registers a handler for incoming DataChannel messages
// on the answerer side. Safe to call before or after the remote DataChannel
// is established.
func (p *Peer) OnDataChannelMessage(handler func(data []byte)) {
	p.mu.Lock()
	p.onMessage = handler
	p.mu.Unlock()
}
