package rtc

import "encoding/json"

// Signaling message types exchanged via the relay server's WebSocket channel.
const (
	SignalOffer  = "signal.offer"
	SignalAnswer = "signal.answer"
	SignalICE    = "signal.ice"
	SignalState  = "signal.state"
)

// Peer connection state values sent in SignalState messages.
const (
	StateConnected    = "connected"
	StateFailed       = "failed"
	StateDisconnected = "disconnected"
)

// Signal represents a WebRTC signaling message exchanged between peers
// via the relay server. The server routes signals by TaskID without
// inspecting the Payload.
type Signal struct {
	Type    string          `json:"type"`
	TaskID  string          `json:"task_id"`
	Payload json.RawMessage `json:"payload,omitempty"`
}
