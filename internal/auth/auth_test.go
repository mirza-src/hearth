package auth

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"testing"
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

func TestMeetingOpenAndApprovalFlows(t *testing.T) {
	mgr, err := NewManager()
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	_, hostJWK := generateTestKey(t)
	mtg, summary, hostDev, hostSess, err := mgr.CreateMeeting("Standup", "Alice", AccessModeApproval, "192.168.1.10:5000", hostJWK)
	if err != nil {
		t.Fatalf("CreateMeeting: %v", err)
	}
	if summary.ParticipantCount != 1 || hostDev.Role != RoleHost || hostDev.MeetingID != mtg.ID {
		t.Fatalf("unexpected meeting/host state: %+v %+v", summary, hostDev)
	}
	if !mgr.ValidateMeetingHostToken(mtg.ID, mtg.HostToken) {
		t.Fatal("expected valid meeting host token")
	}
	if mgr.ValidateMeetingHostToken(mtg.ID, "wrong-token") {
		t.Fatal("expected invalid meeting host token")
	}
	if _, _, err := mgr.ValidateSession(hostSess, "192.168.1.10"); err != nil {
		t.Fatalf("ValidateSession host: %v", err)
	}

	// Join with wrong invite token must fail.
	memberPriv, memberJWK := generateTestKey(t)
	if _, _, err := mgr.JoinMeeting(mtg.ID, "Bob", "bad-invite", "192.168.1.42:55123", memberJWK); !errors.Is(err, ErrInvalidInvite) {
		t.Fatalf("expected ErrInvalidInvite, got %v", err)
	}

	// Join approval meeting -> pending.
	dev, mode, err := mgr.JoinMeeting(mtg.ID, "Bob", mtg.InviteToken, "192.168.1.42:55123", memberJWK)
	if err != nil {
		t.Fatalf("JoinMeeting: %v", err)
	}
	if mode != AccessModeApproval || dev.Status != StatusPending || dev.Role != RoleMember {
		t.Fatalf("unexpected join state: mode=%s dev=%+v", mode, dev)
	}

	// Pending device cannot request challenge yet.
	if _, err := mgr.IssueChallenge(dev.ID, "192.168.1.42"); !errors.Is(err, ErrDeviceNotAllowed) {
		t.Fatalf("expected ErrDeviceNotAllowed before approval, got %v", err)
	}

	// Status endpoint enforces IP binding.
	if _, _, err := mgr.DeviceStatusForIP(mtg.ID, dev.ID, "192.168.1.99"); !errors.Is(err, ErrIPMismatch) {
		t.Fatalf("expected ErrIPMismatch, got %v", err)
	}
	st, role, err := mgr.DeviceStatusForIP(mtg.ID, dev.ID, "192.168.1.42")
	if err != nil || st != StatusPending || role != RoleMember {
		t.Fatalf("unexpected status: %s %s %v", st, role, err)
	}

	// Approve device.
	approved, err := mgr.ApproveDevice(mtg.ID, dev.ID)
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

	// Fresh nonce + valid signature -> session token.
	nonce2, err := mgr.IssueChallenge(dev.ID, "192.168.1.42")
	if err != nil {
		t.Fatalf("IssueChallenge #2: %v", err)
	}
	goodSig := signP1363(t, memberPriv, nonce2)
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
	if sess.Role != RoleMember || sess.MeetingID != mtg.ID {
		t.Fatalf("unexpected session: %+v", sess)
	}

	// Update meeting: switch to open and rotate invite.
	oldInvite := mtg.InviteToken
	newTitle := "Open Sync"
	openMode := AccessModeOpen
	updated, updSummary, err := mgr.UpdateMeeting(mtg.ID, &newTitle, &openMode, true)
	if err != nil {
		t.Fatalf("UpdateMeeting: %v", err)
	}
	if updSummary.Title != newTitle || updSummary.AccessMode != AccessModeOpen || updated.InviteToken == oldInvite {
		t.Fatalf("unexpected updated meeting: %+v %+v", updated, updSummary)
	}

	// Revoke invalidates device and session.
	if err := mgr.RevokeDevice(mtg.ID, dev.ID); err != nil {
		t.Fatalf("RevokeDevice: %v", err)
	}
	if _, _, err := mgr.ValidateSession(token, "192.168.1.42"); !errors.Is(err, ErrInvalidSession) {
		t.Fatalf("expected ErrInvalidSession after revoke, got %v", err)
	}
}

func TestOpenMeetingRateLimitAndEndMeeting(t *testing.T) {
	mgr, err := NewManager()
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	_, hostJWK := generateTestKey(t)
	mtg, _, _, _, err := mgr.CreateMeeting("Open Room", "Host", AccessModeOpen, "127.0.0.1", hostJWK)
	if err != nil {
		t.Fatalf("CreateMeeting: %v", err)
	}

	// Rate limit bad invite guesses.
	_, botJWK := generateTestKey(t)
	for i := 0; i < MaxFailedAttempts; i++ {
		if _, _, err := mgr.JoinMeeting(mtg.ID, "Bot", "wrong-token", "192.168.1.200", botJWK); !errors.Is(err, ErrInvalidInvite) {
			t.Fatalf("attempt %d: expected ErrInvalidInvite, got %v", i, err)
		}
	}
	if _, _, err := mgr.JoinMeeting(mtg.ID, "Bot", "wrong-token", "192.168.1.200", botJWK); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("expected ErrRateLimited, got %v", err)
	}

	// Open meeting auto-approves legitimate join (with or without inviteToken).
	_, memberJWK := generateTestKey(t)
	dev, mode, err := mgr.JoinMeeting(mtg.ID, "Guest", "", "192.168.1.50", memberJWK)
	if err != nil {
		t.Fatalf("JoinMeeting open: %v", err)
	}
	if mode != AccessModeOpen || dev.Status != StatusApproved {
		t.Fatalf("expected auto-approved in open meeting, got mode=%s status=%s", mode, dev.Status)
	}

	// EndMeeting wipes meeting and all its devices.
	removed, err := mgr.EndMeeting(mtg.ID)
	if err != nil {
		t.Fatalf("EndMeeting: %v", err)
	}
	if removed != 2 {
		t.Fatalf("expected 2 devices removed (host + guest), got %d", removed)
	}
	if len(mgr.ListMeetings()) != 0 {
		t.Fatal("expected 0 meetings after EndMeeting")
	}
}
