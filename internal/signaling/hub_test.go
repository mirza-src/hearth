package signaling

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/mirza-src/hearth/internal/auth"
)

func genJWK(t *testing.T) (*ecdsa.PrivateKey, auth.RawECDSAP256JWK) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	xb := make([]byte, 32)
	yb := make([]byte, 32)
	priv.PublicKey.X.FillBytes(xb)
	priv.PublicKey.Y.FillBytes(yb)
	return priv, auth.RawECDSAP256JWK{
		Kty: "EC", Crv: "P-256",
		X: base64.RawURLEncoding.EncodeToString(xb),
		Y: base64.RawURLEncoding.EncodeToString(yb),
	}
}

func makeMemberSession(t *testing.T, mgr *auth.Manager, meetingID, inviteToken, name, ip string) (string, string) {
	t.Helper()
	priv, jwk := genJWK(t)
	dev, _, err := mgr.JoinMeeting(meetingID, name, inviteToken, ip, jwk)
	if err != nil {
		t.Fatalf("JoinMeeting: %v", err)
	}
	nonce, err := mgr.IssueChallenge(dev.ID, ip)
	if err != nil {
		t.Fatalf("IssueChallenge: %v", err)
	}
	nb, _ := base64.RawURLEncoding.DecodeString(nonce)
	sum := sha256.Sum256(nb)
	r, s, err := ecdsa.Sign(rand.Reader, priv, sum[:])
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:64])
	_, tok, err := mgr.VerifyChallenge(dev.ID, ip, nonce, base64.RawURLEncoding.EncodeToString(sig))
	if err != nil {
		t.Fatalf("VerifyChallenge: %v", err)
	}
	return dev.ID, tok
}

func TestMeetingVisibilityAndRelayACLs(t *testing.T) {
	if CanSee("room-a", "room-b") {
		t.Fatal("peers in different meetings must NOT see each other")
	}
	if !CanSee("room-a", "room-a") {
		t.Fatal("peers in the same meeting must see each other")
	}
	if CanRelay("room-a", "room-b", "sdp-offer") {
		t.Fatal("must NOT relay across meetings")
	}
	if CanRelay("room-a", "room-a", "arbitrary-evil-type") {
		t.Fatal("unknown relay subtype must be rejected")
	}
	if !CanRelay("room-a", "room-a", "ice-candidate") {
		t.Fatal("expected valid same-meeting relay")
	}
}

func TestHubMeetingIsolationAndEndMeeting(t *testing.T) {
	mgr, err := auth.NewManager()
	if err != nil {
		t.Fatalf("auth.NewManager: %v", err)
	}
	hub := NewHub(mgr, true)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
		if err != nil {
			return
		}
		hub.ServeWS(r.Context(), conn, r.RemoteAddr)
	}))
	defer srv.Close()

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Unauthenticated connection must be closed.
	badConn, _, err := websocket.Dial(ctx, wsURL, nil)
	if err != nil {
		t.Fatalf("dial badConn: %v", err)
	}
	_ = badConn.Write(ctx, websocket.MessageText, []byte(`{"type":"auth","token":"bogus"}`))
	if _, _, err := badConn.Read(ctx); err == nil {
		t.Fatal("expected bogus auth socket to close")
	}

	// Create two separate meetings.
	_, hostAJWK := genJWK(t)
	mtgA, _, hostA, hostATok, err := mgr.CreateMeeting("Room A", "Alice", auth.AccessModeOpen, "127.0.0.1", hostAJWK)
	if err != nil {
		t.Fatalf("CreateMeeting A: %v", err)
	}
	memAID, memATok := makeMemberSession(t, mgr, mtgA.ID, mtgA.InviteToken, "Bob", "127.0.0.1")

	_, hostBJWK := genJWK(t)
	mtgB, _, hostB, hostBTok, err := mgr.CreateMeeting("Room B", "Carol", auth.AccessModeOpen, "127.0.0.1", hostBJWK)
	if err != nil {
		t.Fatalf("CreateMeeting B: %v", err)
	}

	dialAuthed := func(tok string) (*websocket.Conn, OutboundMessage) {
		c, _, err := websocket.Dial(ctx, wsURL, nil)
		if err != nil {
			t.Fatalf("dial authed: %v", err)
		}
		b, _ := json.Marshal(InboundMessage{Type: "auth", Token: tok})
		if err := c.Write(ctx, websocket.MessageText, b); err != nil {
			t.Fatalf("send auth: %v", err)
		}
		_, data, err := c.Read(ctx)
		if err != nil {
			t.Fatalf("read welcome: %v", err)
		}
		var out OutboundMessage
		if err := json.Unmarshal(data, &out); err != nil {
			t.Fatalf("unmarshal welcome: %v", err)
		}
		if out.Type != "welcome" || out.Meeting == nil {
			t.Fatalf("expected welcome with meeting summary, got %+v", out)
		}
		return c, out
	}

	hostAConn, hostAWelcome := dialAuthed(hostATok)
	defer hostAConn.CloseNow()
	if hostAWelcome.Meeting.ID != mtgA.ID || len(hostAWelcome.Peers) != 0 {
		t.Fatalf("unexpected hostA welcome: %+v", hostAWelcome)
	}

	memAConn, memAWelcome := dialAuthed(memATok)
	defer memAConn.CloseNow()
	if len(memAWelcome.Peers) != 1 || memAWelcome.Peers[0].ID != hostA.ID {
		t.Fatalf("expected memA to see hostA, got %+v", memAWelcome.Peers)
	}

	hostBConn, hostBWelcome := dialAuthed(hostBTok)
	defer hostBConn.CloseNow()
	if hostBWelcome.Meeting.ID != mtgB.ID || len(hostBWelcome.Peers) != 0 {
		t.Fatalf("expected hostB isolated from Room A, got %+v", hostBWelcome)
	}

	if hub.OnlineCountForMeeting(mtgA.ID) != 2 || hub.OnlineCountForMeeting(mtgB.ID) != 1 {
		t.Fatalf("unexpected online counts: A=%d B=%d", hub.OnlineCountForMeeting(mtgA.ID), hub.OnlineCountForMeeting(mtgB.ID))
	}

	// Cross-meeting relay must be rejected.
	crossRelay, _ := json.Marshal(InboundMessage{
		Type:    "relay",
		To:      hostB.ID,
		Subtype: "sdp-offer",
		Payload: json.RawMessage(`{"sdp":"x"}`),
	})
	if err := memAConn.Write(ctx, websocket.MessageText, crossRelay); err != nil {
		t.Fatalf("cross relay write: %v", err)
	}
	_, errData, err := memAConn.Read(ctx)
	if err != nil {
		t.Fatalf("memA read error: %v", err)
	}
	var errMsg OutboundMessage
	_ = json.Unmarshal(errData, &errMsg)
	if errMsg.Type != "error" {
		t.Fatalf("expected error on cross-meeting relay, got %+v", errMsg)
	}

	// Same-meeting relay succeeds with server-stamped From.
	okRelay, _ := json.Marshal(InboundMessage{
		Type:    "relay",
		To:      hostA.ID,
		Subtype: "e2ee-key-offer",
		Payload: json.RawMessage(`{"k":"v"}`),
	})
	if err := memAConn.Write(ctx, websocket.MessageText, okRelay); err != nil {
		t.Fatalf("memA->hostA write: %v", err)
	}
	var gotRelay OutboundMessage
	for {
		_, d, err := hostAConn.Read(ctx)
		if err != nil {
			t.Fatalf("hostA read: %v", err)
		}
		var m OutboundMessage
		_ = json.Unmarshal(d, &m)
		if m.Type == "relay" {
			gotRelay = m
			break
		}
	}
	if gotRelay.From != memAID || gotRelay.Subtype != "e2ee-key-offer" {
		t.Fatalf("unexpected relayed message: %+v", gotRelay)
	}

	// DisconnectMeeting sends revoked to Room A only.
	hub.DisconnectMeeting(mtgA.ID)
	_, revData, err := memAConn.Read(ctx)
	if err != nil {
		t.Fatalf("expected revoked message before close, got err: %v", err)
	}
	var revMsg OutboundMessage
	_ = json.Unmarshal(revData, &revMsg)
	if revMsg.Type != "revoked" {
		t.Fatalf("expected revoked, got %+v", revMsg)
	}
}

func TestHostDisconnectEndsMeetingAndReplacementDoesNot(t *testing.T) {
	mgr, err := auth.NewManager()
	if err != nil {
		t.Fatalf("auth.NewManager: %v", err)
	}
	hub := NewHub(mgr, true)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
		if err != nil {
			return
		}
		hub.ServeWS(r.Context(), conn, r.RemoteAddr)
	}))
	defer srv.Close()

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	dialAuthed := func(tok string) *websocket.Conn {
		c, _, err := websocket.Dial(ctx, wsURL, nil)
		if err != nil {
			t.Fatalf("dial authed: %v", err)
		}
		b, _ := json.Marshal(InboundMessage{Type: "auth", Token: tok})
		if err := c.Write(ctx, websocket.MessageText, b); err != nil {
			t.Fatalf("send auth: %v", err)
		}
		_, data, err := c.Read(ctx)
		if err != nil {
			t.Fatalf("read welcome: %v", err)
		}
		var out OutboundMessage
		if err := json.Unmarshal(data, &out); err != nil {
			t.Fatalf("unmarshal welcome: %v", err)
		}
		if out.Type != "welcome" {
			t.Fatalf("expected welcome, got %+v", out)
		}
		return c
	}

	// Create two meetings: A and B.
	_, hostAJWK := genJWK(t)
	mtgA, _, _, hostATok, err := mgr.CreateMeeting("Room A", "Alice", auth.AccessModeOpen, "127.0.0.1", hostAJWK)
	if err != nil {
		t.Fatalf("CreateMeeting A: %v", err)
	}
	_, memATok := makeMemberSession(t, mgr, mtgA.ID, mtgA.InviteToken, "Bob", "127.0.0.1")

	_, hostBJWK := genJWK(t)
	mtgB, _, _, hostBTok, err := mgr.CreateMeeting("Room B", "Carol", auth.AccessModeOpen, "127.0.0.1", hostBJWK)
	if err != nil {
		t.Fatalf("CreateMeeting B: %v", err)
	}
	_, memBTok := makeMemberSession(t, mgr, mtgB.ID, mtgB.InviteToken, "Dave", "127.0.0.1")

	hostAConn := dialAuthed(hostATok)
	memAConn := dialAuthed(memATok)
	defer memAConn.CloseNow()

	hostBConn1 := dialAuthed(hostBTok)
	defer hostBConn1.CloseNow()
	memBConn := dialAuthed(memBTok)
	defer memBConn.CloseNow()

	// Replacing hostB's socket must NOT end meeting B.
	hostBConn2 := dialAuthed(hostBTok)
	defer hostBConn2.CloseNow()
	// Give the replaced socket's deferred removeClient time to run.
	time.Sleep(100 * time.Millisecond)

	if _, _, ok := mgr.GetMeeting(mtgB.ID); !ok {
		t.Fatal("host socket replacement must NOT end meeting B")
	}
	if hub.OnlineCountForMeeting(mtgB.ID) != 2 {
		t.Fatalf("expected 2 online in meeting B after host replacement, got %d", hub.OnlineCountForMeeting(mtgB.ID))
	}

	// Closing hostA's socket ends meeting A and disconnects memA with reason "host-left".
	_ = hostAConn.Close(websocket.StatusNormalClosure, "host leaving")

	var revMsg OutboundMessage
	for {
		_, data, err := memAConn.Read(ctx)
		if err != nil {
			t.Fatalf("expected revoked(host-left) for memA before close, got err: %v", err)
		}
		var m OutboundMessage
		if err := json.Unmarshal(data, &m); err != nil {
			t.Fatalf("unmarshal memA msg: %v", err)
		}
		if m.Type == "revoked" {
			revMsg = m
			break
		}
	}
	if revMsg.Reason != "host-left" {
		t.Fatalf("expected reason host-left, got %+v", revMsg)
	}
	if _, _, ok := mgr.GetMeeting(mtgA.ID); ok {
		t.Fatal("expected meeting A to be removed from auth.Manager after host disconnect")
	}

	// Meeting B must be completely unaffected.
	if _, _, ok := mgr.GetMeeting(mtgB.ID); !ok {
		t.Fatal("unrelated meeting B must remain active when meeting A's host disconnects")
	}
	if err := memBConn.Write(ctx, websocket.MessageText, []byte(`{"type":"ping"}`)); err != nil {
		t.Fatalf("memB write ping: %v", err)
	}
	gotPong := false
	for {
		_, data, err := memBConn.Read(ctx)
		if err != nil {
			t.Fatalf("memB read pong: %v", err)
		}
		var m OutboundMessage
		_ = json.Unmarshal(data, &m)
		if m.Type == "revoked" {
			t.Fatalf("memB in unrelated meeting B must not be revoked: %+v", m)
		}
		if m.Type == "pong" {
			gotPong = true
			break
		}
	}
	if !gotPong {
		t.Fatal("expected pong from memB")
	}
}
