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
	"github.com/mirza-src/lanlens/internal/auth"
)

func makePairedSession(t *testing.T, mgr *auth.Manager, role auth.Role, name, ip string) (string, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	xb := make([]byte, 32)
	yb := make([]byte, 32)
	priv.PublicKey.X.FillBytes(xb)
	priv.PublicKey.Y.FillBytes(yb)
	jwk := auth.RawECDSAP256JWK{
		Kty: "EC", Crv: "P-256",
		X: base64.RawURLEncoding.EncodeToString(xb),
		Y: base64.RawURLEncoding.EncodeToString(yb),
	}
	if role == auth.RoleHost {
		dev, tok, err := mgr.CreateHostSession(ip, name, jwk)
		if err != nil {
			t.Fatalf("host session: %v", err)
		}
		return dev.ID, tok
	}
	inv, err := mgr.CreateInvite(role, true, time.Minute)
	if err != nil {
		t.Fatalf("create invite: %v", err)
	}
	dev, err := mgr.RequestPair(inv.QRToken, name, ip, jwk)
	if err != nil {
		t.Fatalf("request pair: %v", err)
	}
	nonce, err := mgr.IssueChallenge(dev.ID, ip)
	if err != nil {
		t.Fatalf("issue challenge: %v", err)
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
		t.Fatalf("verify: %v", err)
	}
	return dev.ID, tok
}

func TestRoleVisibilityAndRelayACLs(t *testing.T) {
	if CanSee(auth.RoleCamera, auth.RoleCamera) {
		t.Fatal("camera must NOT see another camera")
	}
	if CanRelay(auth.RoleCamera, auth.RoleCamera, "sdp-offer") {
		t.Fatal("camera must NOT relay to another camera")
	}
	if !CanSee(auth.RoleHost, auth.RoleCamera) {
		t.Fatal("host must see camera")
	}
	if CanRelay(auth.RoleHost, auth.RoleCamera, "arbitrary-evil-type") {
		t.Fatal("unknown relay subtype must be rejected")
	}
}

func TestHubAuthCameraIsolationAndPanic(t *testing.T) {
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

	// Host and two cameras connect from 127.0.0.1 (same IP as httptest client).
	hostID, hostTok := makePairedSession(t, mgr, auth.RoleHost, "Host TV", "127.0.0.1")
	cam1ID, cam1Tok := makePairedSession(t, mgr, auth.RoleCamera, "Cam 1", "127.0.0.1")
	cam2ID, cam2Tok := makePairedSession(t, mgr, auth.RoleCamera, "Cam 2", "127.0.0.1")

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
		if out.Type != "welcome" {
			t.Fatalf("expected welcome, got %s", out.Type)
		}
		return c, out
	}

	hostConn, _ := dialAuthed(hostTok)
	defer hostConn.CloseNow()

	cam1Conn, cam1Welcome := dialAuthed(cam1Tok)
	defer cam1Conn.CloseNow()
	if len(cam1Welcome.Peers) != 1 || cam1Welcome.Peers[0].ID != hostID {
		t.Fatalf("expected cam1 to see only host, got %+v", cam1Welcome.Peers)
	}

	cam2Conn, cam2Welcome := dialAuthed(cam2Tok)
	defer cam2Conn.CloseNow()
	// Cam2 must only see host, NOT cam1!
	if len(cam2Welcome.Peers) != 1 || cam2Welcome.Peers[0].ID != hostID {
		t.Fatalf("expected cam2 to see only host (isolated from cam1), got %+v", cam2Welcome.Peers)
	}

	// Cam1 tries to relay to Cam2 -> must get error.
	relayBytes, _ := json.Marshal(InboundMessage{
		Type:    "relay",
		To:      cam2ID,
		Subtype: "sdp-offer",
		Payload: json.RawMessage(`{"sdp":"x"}`),
	})
	if err := cam1Conn.Write(ctx, websocket.MessageText, relayBytes); err != nil {
		t.Fatalf("cam1 relay write: %v", err)
	}
	_, errData, err := cam1Conn.Read(ctx)
	if err != nil {
		t.Fatalf("cam1 read error: %v", err)
	}
	var errMsg OutboundMessage
	_ = json.Unmarshal(errData, &errMsg)
	if errMsg.Type != "error" {
		t.Fatalf("expected ACL error on cam1->cam2 relay, got %+v", errMsg)
	}

	// Cam1 relays to Host -> Host receives it with server-stamped From = cam1ID.
	okRelay, _ := json.Marshal(InboundMessage{
		Type:    "relay",
		To:      hostID,
		Subtype: "e2ee-key-offer",
		Payload: json.RawMessage(`{"k":"v"}`),
	})
	if err := cam1Conn.Write(ctx, websocket.MessageText, okRelay); err != nil {
		t.Fatalf("cam1->host write: %v", err)
	}
	var gotRelay OutboundMessage
	for {
		_, d, err := hostConn.Read(ctx)
		if err != nil {
			t.Fatalf("host read: %v", err)
		}
		var m OutboundMessage
		_ = json.Unmarshal(d, &m)
		if m.Type == "relay" {
			gotRelay = m
			break
		}
	}
	if gotRelay.From != cam1ID || gotRelay.Subtype != "e2ee-key-offer" {
		t.Fatalf("unexpected relayed message: %+v", gotRelay)
	}

	// Panic disconnect closes camera sockets with revoked notification.
	mgr.PanicRevokeAll()
	hub.DisconnectAllNonHost()
	_, revData, err := cam1Conn.Read(ctx)
	if err != nil {
		t.Fatalf("expected revoked message before close, got err: %v", err)
	}
	var revMsg OutboundMessage
	_ = json.Unmarshal(revData, &revMsg)
	if revMsg.Type != "revoked" {
		t.Fatalf("expected revoked, got %+v", revMsg)
	}
}
