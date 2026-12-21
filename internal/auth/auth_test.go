package auth

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"testing"
	"time"
)

func generateTestKey(t *testing.T) (*ecdsa.PrivateKey, RawECDSAP256JWK) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	xb := make([]byte, 32)
	yb := make([]byte, 32)
	priv.PublicKey.X.FillBytes(xb)
	priv.PublicKey.Y.FillBytes(yb)
	jwk := RawECDSAP256JWK{
		Kty: "EC",
		Crv: "P-256",
		X:   base64.RawURLEncoding.EncodeToString(xb),
		Y:   base64.RawURLEncoding.EncodeToString(yb),
	}
	return priv, jwk
}

func signP1363(t *testing.T, priv *ecdsa.PrivateKey, nonceB64 string) string {
	t.Helper()
	nonce, err := base64.RawURLEncoding.DecodeString(nonceB64)
	if err != nil {
		t.Fatalf("decode nonce: %v", err)
	}
	sum := sha256.Sum256(nonce)
	r, s, err := ecdsa.Sign(rand.Reader, priv, sum[:])
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:64])
	return base64.RawURLEncoding.EncodeToString(sig)
}

func TestFullPairingChallengeAndRevocation(t *testing.T) {
	mgr, err := NewManager()
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	if !mgr.ValidateHostToken(mgr.HostToken()) {
		t.Fatal("expected valid host token")
	}
	if mgr.ValidateHostToken("bad") {
		t.Fatal("expected invalid host token")
	}

	inv, err := mgr.CreateInvite(RoleCamera, false, time.Minute)
	if err != nil {
		t.Fatalf("CreateInvite: %v", err)
	}

	priv, jwk := generateTestKey(t)
	dev, err := mgr.RequestPair(inv.Code, "Kitchen Cam", "192.168.1.42:55123", jwk)
	if err != nil {
		t.Fatalf("RequestPair: %v", err)
	}
	if dev.Status != StatusPending {
		t.Fatalf("expected pending, got %s", dev.Status)
	}

	// Single-use invite must reject replay.
	if _, err := mgr.RequestPair(inv.Code, "Replay Cam", "192.168.1.43", jwk); !errors.Is(err, ErrInvalidInvite) {
		t.Fatalf("expected ErrInvalidInvite on replay, got %v", err)
	}

	// Pending device cannot request challenge yet.
	if _, err := mgr.IssueChallenge(dev.ID, "192.168.1.42"); !errors.Is(err, ErrDeviceNotAllowed) {
		t.Fatalf("expected ErrDeviceNotAllowed before approval, got %v", err)
	}

	// Approve device.
	approved, err := mgr.ApproveDevice(dev.ID)
	if err != nil {
		t.Fatalf("ApproveDevice: %v", err)
	}
	if approved.Status != StatusApproved {
		t.Fatalf("expected approved, got %s", approved.Status)
	}

	// Issue challenge (reject wrong IP).
	if _, err := mgr.IssueChallenge(dev.ID, "192.168.1.99"); !errors.Is(err, ErrIPMismatch) {
		t.Fatalf("expected ErrIPMismatch, got %v", err)
	}
	nonce, err := mgr.IssueChallenge(dev.ID, "192.168.1.42")
	if err != nil {
		t.Fatalf("IssueChallenge: %v", err)
	}

	// Wrong key signature must fail.
	badPriv, _ := generateTestKey(t)
	badSig := signP1363(t, badPriv, nonce)
	if _, _, err := mgr.VerifyChallenge(dev.ID, "192.168.1.42", nonce, badSig); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature, got %v", err)
	}

	// Nonce was consumed on failed verify; issue fresh nonce and verify with real key.
	nonce2, err := mgr.IssueChallenge(dev.ID, "192.168.1.42")
	if err != nil {
		t.Fatalf("IssueChallenge #2: %v", err)
	}
	goodSig := signP1363(t, priv, nonce2)
	_, token, err := mgr.VerifyChallenge(dev.ID, "192.168.1.42", nonce2, goodSig)
	if err != nil {
		t.Fatalf("VerifyChallenge: %v", err)
	}

	// Session must validate only for bound IP.
	if _, _, err := mgr.ValidateSession(token, "192.168.1.99"); !errors.Is(err, ErrIPMismatch) {
		t.Fatalf("expected ErrIPMismatch on session theft attempt, got %v", err)
	}
	sess, _, err := mgr.ValidateSession(token, "192.168.1.42")
	if err != nil {
		t.Fatalf("ValidateSession: %v", err)
	}
	if sess.Role != RoleCamera {
		t.Fatalf("expected RoleCamera, got %s", sess.Role)
	}

	// Revoke invalidates device and session.
	if err := mgr.RevokeDevice(dev.ID); err != nil {
		t.Fatalf("RevokeDevice: %v", err)
	}
	if _, _, err := mgr.ValidateSession(token, "192.168.1.42"); !errors.Is(err, ErrInvalidSession) {
		t.Fatalf("expected ErrInvalidSession after revoke, got %v", err)
	}
}

func TestRateLimitingAndPanicRevokeAll(t *testing.T) {
	mgr, err := NewManager()
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	_, jwk := generateTestKey(t)

	for i := 0; i < MaxFailedAttempts; i++ {
		if _, err := mgr.RequestPair("WRONG-CODE", "Bot", "192.168.1.200", jwk); !errors.Is(err, ErrInvalidInvite) {
			t.Fatalf("attempt %d: expected ErrInvalidInvite, got %v", i, err)
		}
	}
	if _, err := mgr.RequestPair("WRONG-CODE", "Bot", "192.168.1.200", jwk); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("expected ErrRateLimited, got %v", err)
	}

	// Host session survives PanicRevokeAll while remote devices are wiped.
	_, hostJWK := generateTestKey(t)
	_, hostToken, err := mgr.CreateHostSession("127.0.0.1:4444", "Host PC", hostJWK)
	if err != nil {
		t.Fatalf("CreateHostSession: %v", err)
	}
	inv, err := mgr.CreateInvite(RoleCaller, true, time.Minute)
	if err != nil {
		t.Fatalf("CreateInvite: %v", err)
	}
	_, callerJWK := generateTestKey(t)
	if _, err := mgr.RequestPair(inv.QRToken, "Phone", "192.168.1.10", callerJWK); err != nil {
		t.Fatalf("RequestPair caller: %v", err)
	}

	removed := mgr.PanicRevokeAll()
	if removed != 1 {
		t.Fatalf("expected 1 device removed, got %d", removed)
	}
	if _, _, err := mgr.ValidateSession(hostToken, "127.0.0.1"); err != nil {
		t.Fatalf("expected host session to survive panic: %v", err)
	}
}
