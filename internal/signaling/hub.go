package signaling

import (
	"context"
	"encoding/json"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/mirza-src/lanlens/internal/auth"
)

const (
	authTimeout  = 5 * time.Second
	writeTimeout = 5 * time.Second
	maxMsgBytes  = 256 * 1024
)

type client struct {
	conn      *websocket.Conn
	sessionID string
	state     PeerState
	sendCh    chan OutboundMessage
	closeOnce sync.Once
}

func (c *client) enqueue(msg OutboundMessage) {
	select {
	case c.sendCh <- msg:
	default:
		// Slow client; drop rather than blocking hub lock or buffering unbounded RAM.
	}
}

func (c *client) closeWith(code websocket.StatusCode, reason string) {
	c.closeOnce.Do(func() {
		_ = c.conn.Close(code, reason)
	})
}

// Hub routes encrypted signaling messages strictly in RAM with role-based ACLs.
// It never logs or persists SDP, keys, or media metadata.
type Hub struct {
	auth       *auth.Manager
	strictE2EE bool

	mu      sync.RWMutex
	clients map[string]*client
}

// NewHub constructs a new RAM-only signaling hub.
func NewHub(authMgr *auth.Manager, strictE2EE bool) *Hub {
	return &Hub{
		auth:       authMgr,
		strictE2EE: strictE2EE,
		clients:    make(map[string]*client),
	}
}

// ServeWS upgrades an HTTP connection, requires first-message auth within 5s,
// and runs the signaling read/write loops until disconnect or revocation.
func (h *Hub) ServeWS(ctx context.Context, conn *websocket.Conn, remoteIP string) {
	conn.SetReadLimit(maxMsgBytes)

	authCtx, cancel := context.WithTimeout(ctx, authTimeout)
	_, rawAuth, err := conn.Read(authCtx)
	cancel()
	if err != nil {
		_ = conn.Close(websocket.StatusPolicyViolation, "auth timeout")
		return
	}

	var authMsg InboundMessage
	if err := json.Unmarshal(rawAuth, &authMsg); err != nil || authMsg.Type != "auth" || authMsg.Token == "" {
		_ = conn.Close(websocket.StatusPolicyViolation, "unauthorized")
		return
	}

	sess, dev, err := h.auth.ValidateSession(authMsg.Token, remoteIP)
	if err != nil {
		_ = conn.Close(websocket.StatusPolicyViolation, "unauthorized")
		return
	}

	defaultMode := "wall"
	switch dev.Role {
	case auth.RoleCamera:
		defaultMode = "camera"
	case auth.RoleCaller:
		defaultMode = "call"
	}

	c := &client{
		conn:      conn,
		sessionID: sess.Token,
		state: PeerState{
			PublicDevice: *dev,
			Mode:         defaultMode,
			Streaming:    false,
		},
		sendCh: make(chan OutboundMessage, 64),
	}

	// Register client and snapshot visible peers.
	h.mu.Lock()
	if old, exists := h.clients[dev.ID]; exists {
		old.closeWith(websocket.StatusNormalClosure, "replaced")
	}
	h.clients[dev.ID] = c

	visiblePeers := make([]PeerState, 0, len(h.clients))
	notifyJoin := make([]*client, 0, len(h.clients))
	for id, other := range h.clients {
		if id == dev.ID {
			continue
		}
		if CanSee(c.state.Role, other.state.Role) {
			visiblePeers = append(visiblePeers, other.state)
		}
		if CanSee(other.state.Role, c.state.Role) {
			notifyJoin = append(notifyJoin, other)
		}
	}
	h.mu.Unlock()

	c.enqueue(OutboundMessage{
		Type:      "welcome",
		Self:      &c.state,
		Peers:     visiblePeers,
		StrictE2E: h.strictE2EE,
	})
	joinMsg := OutboundMessage{Type: "peer-joined", Peer: &c.state}
	for _, other := range notifyJoin {
		other.enqueue(joinMsg)
	}

	writeCtx, stopWriter := context.WithCancel(ctx)
	writerDone := make(chan struct{})
	go func() {
		defer close(writerDone)
		for {
			select {
			case <-writeCtx.Done():
				return
			case msg := <-c.sendCh:
				b, err := json.Marshal(msg)
				if err != nil {
					continue
				}
				wc, wcCancel := context.WithTimeout(writeCtx, writeTimeout)
				err = conn.Write(wc, websocket.MessageText, b)
				wcCancel()
				if err != nil {
					return
				}
			}
		}
	}()

	defer func() {
		stopWriter()
		<-writerDone
		c.closeWith(websocket.StatusNormalClosure, "bye")
		h.removeClient(dev.ID, c)
	}()

	for {
		_, data, err := conn.Read(ctx)
		if err != nil {
			return
		}
		var msg InboundMessage
		if err := json.Unmarshal(data, &msg); err != nil {
			continue
		}
		h.handleMessage(c, msg)
	}
}

func (h *Hub) handleMessage(from *client, msg InboundMessage) {
	switch msg.Type {
	case "relay":
		h.mu.RLock()
		target, ok := h.clients[msg.To]
		h.mu.RUnlock()
		if !ok {
			from.enqueue(OutboundMessage{Type: "error", Error: "target peer offline"})
			return
		}
		if !CanRelay(from.state.Role, target.state.Role, msg.Subtype) {
			from.enqueue(OutboundMessage{Type: "error", Error: "relay forbidden by role ACL"})
			return
		}
		// Always stamp From server-side to prevent sender spoofing.
		target.enqueue(OutboundMessage{
			Type:    "relay",
			From:    from.state.ID,
			Subtype: msg.Subtype,
			Payload: msg.Payload,
		})

	case "status-update":
		h.mu.Lock()
		if msg.Mode != "" {
			if from.state.Role == auth.RoleCamera {
				from.state.Mode = "camera"
			} else if msg.Mode == "wall" || msg.Mode == "call" || msg.Mode == "camera" {
				from.state.Mode = msg.Mode
			}
		}
		if msg.Streaming != nil {
			from.state.Streaming = *msg.Streaming
		}
		if msg.Name != "" {
			from.state.Name = msg.Name
		}
		snapshot := from.state
		recipients := make([]*client, 0, len(h.clients))
		for id, other := range h.clients {
			if id == from.state.ID {
				continue
			}
			if CanSee(other.state.Role, snapshot.Role) {
				recipients = append(recipients, other)
			}
		}
		h.mu.Unlock()

		upd := OutboundMessage{Type: "peer-updated", Peer: &snapshot}
		for _, other := range recipients {
			other.enqueue(upd)
		}

	case "ping":
		from.enqueue(OutboundMessage{Type: "pong"})
	}
}

func (h *Hub) removeClient(deviceID string, c *client) {
	h.mu.Lock()
	cur, ok := h.clients[deviceID]
	if !ok || cur != c {
		h.mu.Unlock()
		return
	}
	delete(h.clients, deviceID)
	recipients := make([]*client, 0, len(h.clients))
	for _, other := range h.clients {
		if CanSee(other.state.Role, c.state.Role) {
			recipients = append(recipients, other)
		}
	}
	h.mu.Unlock()

	left := OutboundMessage{Type: "peer-left", PeerID: deviceID}
	for _, other := range recipients {
		other.enqueue(left)
	}
}

// BroadcastHostEvent delivers administrative updates exclusively to connected Host clients.
func (h *Hub) BroadcastHostEvent(event string, data any) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	msg := OutboundMessage{Type: "host-event", Event: event, Data: data}
	for _, c := range h.clients {
		if c.state.Role == auth.RoleHost {
			c.enqueue(msg)
		}
	}
}

// OnlineDeviceIDs returns a set of currently connected device IDs.
func (h *Hub) OnlineDeviceIDs() map[string]bool {
	h.mu.RLock()
	defer h.mu.RUnlock()
	out := make(map[string]bool, len(h.clients))
	for id := range h.clients {
		out[id] = true
	}
	return out
}

// DisconnectDevice notifies and forcibly closes a revoked device's socket.
func (h *Hub) DisconnectDevice(deviceID string) {
	h.mu.RLock()
	c, ok := h.clients[deviceID]
	h.mu.RUnlock()
	if !ok {
		return
	}
	c.enqueue(OutboundMessage{Type: "revoked"})
	time.AfterFunc(50*time.Millisecond, func() {
		c.closeWith(websocket.StatusPolicyViolation, "revoked")
	})
}

// DisconnectAllNonHost immediately notifies and closes every non-host client socket.
func (h *Hub) DisconnectAllNonHost() {
	h.mu.RLock()
	targets := make([]*client, 0, len(h.clients))
	for _, c := range h.clients {
		if c.state.Role != auth.RoleHost {
			targets = append(targets, c)
		}
	}
	h.mu.RUnlock()
	for _, c := range targets {
		c.enqueue(OutboundMessage{Type: "revoked"})
		go func(cl *client) {
			time.Sleep(50 * time.Millisecond)
			cl.closeWith(websocket.StatusPolicyViolation, "panic revoke")
		}(c)
	}
}
