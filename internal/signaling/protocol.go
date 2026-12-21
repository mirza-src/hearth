package signaling

import (
	"encoding/json"

	"github.com/mirza-src/lanlens/internal/auth"
)

// PeerState describes a connected device's live presence and mode.
type PeerState struct {
	auth.PublicDevice
	Mode      string `json:"mode"`
	Streaming bool   `json:"streaming"`
}

// InboundMessage is sent by authenticated WebSocket clients to the RAM-only hub.
type InboundMessage struct {
	Type      string          `json:"type"`
	Token     string          `json:"token,omitempty"`
	To        string          `json:"to,omitempty"`
	Subtype   string          `json:"subtype,omitempty"`
	Payload   json.RawMessage `json:"payload,omitempty"`
	Mode      string          `json:"mode,omitempty"`
	Streaming *bool           `json:"streaming,omitempty"`
	Name      string          `json:"name,omitempty"`
}

// OutboundMessage is sent by the RAM-only hub to authenticated WebSocket clients.
type OutboundMessage struct {
	Type      string          `json:"type"`
	Self      *PeerState      `json:"self,omitempty"`
	Peers     []PeerState     `json:"peers,omitempty"`
	Peer      *PeerState      `json:"peer,omitempty"`
	PeerID    string          `json:"peerId,omitempty"`
	From      string          `json:"from,omitempty"`
	Subtype   string          `json:"subtype,omitempty"`
	Payload   json.RawMessage `json:"payload,omitempty"`
	Event     string          `json:"event,omitempty"`
	Data      any             `json:"data,omitempty"`
	Error     string          `json:"error,omitempty"`
	StrictE2E bool            `json:"strictE2EE,omitempty"`
}

// Allowed relay subtypes prevent arbitrary signaling abuse.
var allowedRelaySubtypes = map[string]bool{
	"e2ee-key-offer":   true,
	"e2ee-key-answer":  true,
	"e2ee-ratchet":     true,
	"sdp-offer":        true,
	"sdp-answer":       true,
	"ice-candidate":    true,
	"intercom-request": true,
	"intercom-stop":    true,
	"camera-switch":    true,
}

// CanSee enforces least-privilege peer discovery rules.
// Camera nodes can NEVER discover or see other camera nodes.
func CanSee(viewer, target auth.Role) bool {
	if viewer == auth.RoleCamera && target == auth.RoleCamera {
		return false
	}
	return true
}

// CanRelay enforces least-privilege message forwarding rules.
// Camera nodes can NEVER relay signaling messages to other camera nodes.
func CanRelay(from, to auth.Role, subtype string) bool {
	if !allowedRelaySubtypes[subtype] {
		return false
	}
	if from == auth.RoleCamera && to == auth.RoleCamera {
		return false
	}
	return true
}
