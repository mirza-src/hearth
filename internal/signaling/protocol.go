package signaling

import (
	"encoding/json"

	"github.com/mirza-src/hearth/internal/auth"
)

// PeerState describes a connected participant's live presence and media toggle state.
type PeerState struct {
	auth.PublicDevice
	VideoOn  bool `json:"videoOn"`
	AudioOn  bool `json:"audioOn"`
	ScreenOn bool `json:"screenOn"`
}

// InboundMessage is sent by authenticated WebSocket clients to the RAM-only hub.
type InboundMessage struct {
	Type     string          `json:"type"`
	Token    string          `json:"token,omitempty"`
	To       string          `json:"to,omitempty"`
	Subtype  string          `json:"subtype,omitempty"`
	Payload  json.RawMessage `json:"payload,omitempty"`
	VideoOn  *bool           `json:"videoOn,omitempty"`
	AudioOn  *bool           `json:"audioOn,omitempty"`
	ScreenOn *bool           `json:"screenOn,omitempty"`
	Name     string          `json:"name,omitempty"`
}

// OutboundMessage is sent by the RAM-only hub to authenticated WebSocket clients.
type OutboundMessage struct {
	Type       string               `json:"type"`
	Self       *PeerState           `json:"self,omitempty"`
	Peers      []PeerState          `json:"peers,omitempty"`
	Peer       *PeerState           `json:"peer,omitempty"`
	PeerID     string               `json:"peerId,omitempty"`
	Meeting    *auth.MeetingSummary `json:"meeting,omitempty"`
	From       string               `json:"from,omitempty"`
	Subtype    string               `json:"subtype,omitempty"`
	Payload    json.RawMessage      `json:"payload,omitempty"`
	Event      string               `json:"event,omitempty"`
	Data       any                  `json:"data,omitempty"`
	Error      string               `json:"error,omitempty"`
	Reason     string               `json:"reason,omitempty"`
	StrictE2EE bool                 `json:"strictE2EE,omitempty"`
}

// Allowed relay subtypes prevent arbitrary signaling abuse.
var allowedRelaySubtypes = map[string]bool{
	"e2ee-key-offer":  true,
	"e2ee-key-answer": true,
	"e2ee-ratchet":    true,
	"sdp-offer":       true,
	"sdp-answer":      true,
	"ice-candidate":   true,
}

// CanSee enforces strict per-meeting isolation: peers only discover others in the same meeting.
func CanSee(fromMeetingID, toMeetingID string) bool {
	return fromMeetingID != "" && fromMeetingID == toMeetingID
}

// CanRelay enforces strict per-meeting isolation and relay subtype allowlisting.
func CanRelay(fromMeetingID, toMeetingID, subtype string) bool {
	if !allowedRelaySubtypes[subtype] {
		return false
	}
	return CanSee(fromMeetingID, toMeetingID)
}
