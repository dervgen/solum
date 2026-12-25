// Package rtc provides WebRTC DataChannel connectivity for peer-to-peer
// streaming between worker agents and mobile clients, with automatic
// fallback to server-relayed transport.
//
// The package exposes two roles:
//   - Offerer (Worker side): creates a DataChannel and generates an SDP offer.
//   - Answerer (Mobile/test side): accepts an offer and responds with an answer.
//
// Signaling messages (SDP offers/answers, ICE candidates) are exchanged via
// a relay server using the [Signal] type. The relay server does not interpret
// the payload; it simply routes messages by task ID.
package rtc

import (
	"time"

	"github.com/pion/webrtc/v4"
)

// Config holds configuration for WebRTC peer connections.
type Config struct {
	// ICEServers lists the STUN/TURN server URLs for ICE candidate gathering.
	// Defaults to Google public STUN servers if empty.
	ICEServers []string

	// ICETimeout is the maximum time to wait for ICE connectivity before
	// declaring the connection attempt failed. Defaults to 8 seconds.
	ICETimeout time.Duration

	// Ordered indicates whether DataChannel messages must be delivered
	// in order. Defaults to true.
	Ordered bool
}

// DefaultConfig returns a Config populated with sensible defaults.
func DefaultConfig() Config {
	return Config{
		ICEServers: []string{
			"stun:stun.l.google.com:19302",
			"stun:stun1.l.google.com:19302",
		},
		ICETimeout: 8 * time.Second,
		Ordered:    true,
	}
}

// webrtcConfig converts Config into pion's Configuration.
func (c Config) webrtcConfig() webrtc.Configuration {
	servers := make([]webrtc.ICEServer, 0, len(c.ICEServers))
	for _, url := range c.ICEServers {
		servers = append(servers, webrtc.ICEServer{URLs: []string{url}})
	}
	return webrtc.Configuration{ICEServers: servers}
}
