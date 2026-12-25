package auth

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"math/big"
	"net"
	"sort"
	"strings"
	"sync"
	"time"
)

// Role defines a device's role inside a meeting.
type Role string

const (
	RoleHost   Role = "host"
	RoleMember Role = "member"
)

// AccessMode controls whether new participants enter immediately or wait for host approval.
type AccessMode string

const (
	AccessModeOpen     AccessMode = "open"
	AccessModeApproval AccessMode = "approval"
)

// DeviceStatus represents the admission state of a device inside a meeting.
type DeviceStatus string

const (
	StatusPending  DeviceStatus = "pending"
	StatusApproved DeviceStatus = "approved"
	StatusRejected DeviceStatus = "rejected"
	StatusRevoked  DeviceStatus = "revoked"
)

const (
	DefaultChallengeTTL = 30 * time.Second
	MaxFailedAttempts   = 5
	RateLimitWindow     = 5 * time.Minute
)

var (
	ErrInvalidRole       = errors.New("invalid role")
	ErrInvalidAccessMode = errors.New("invalid access mode")
	ErrInvalidPublicKey  = errors.New("invalid ECDSA P-256 public key")
	ErrInvalidInvite     = errors.New("invalid invite token")
	ErrRateLimited       = errors.New("too many failed attempts, try again later")
	ErrMeetingNotFound   = errors.New("meeting not found")
	ErrDeviceNotFound    = errors.New("device not found")
	ErrDeviceNotAllowed  = errors.New("device is not approved")
	ErrInvalidChallenge  = errors.New("invalid or expired challenge")
	ErrInvalidSignature  = errors.New("invalid ECDSA signature")
	ErrInvalidSession    = errors.New("invalid session")
	ErrIPMismatch        = errors.New("client IP mismatch")
	ErrForbidden         = errors.New("forbidden")
)

// SASEmojis provides 64 clear, distinguishable emojis for 4-symbol SAS fingerprints.
var SASEmojis = []string{
	"🔒", "🔑", "🛡️", "🚀", "🌟", "🔥", "⚡", "🌈",
	"🎯", "🎲", "💎", "🧭", "⚓", "🛰️", "🔭", "🎧",
	"📷", "🎬", "🔔", "⏰", "☀️", "🌙", "⭐", "☁️",
	"❄️", "🍀", "🌲", "🌵", "🌻", "🍎", "🍊", "🍇",
	"🍉", "🍓", "🥑", "🍋", "🦊", "🐺", "🐻", "🐼",
	"🦁", "🐯", "🐸", "🦉", "🦅", "🐢", "🐬", "🐙",
	"🦋", "🐝", "🐞", "🦄", "🏠", "🏰", "🌉", "⛰️",
	"🌊", "🎈", "🎁", "🎸", "🎹", "🏆", "✈️", "🚲",
}

// RawECDSAP256JWK represents a browser-exported ECDSA P-256 public key in JWK form.
type RawECDSAP256JWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

// Meeting represents an active RAM-only video meeting room.
type Meeting struct {
	ID           string
	Title        string
	HostName     string
	AccessMode   AccessMode
	HostToken    string
	InviteToken  string
	CreatedAt    time.Time
	HostDeviceID string
}

// MeetingSummary is the public wire representation of a meeting.
type MeetingSummary struct {
	ID               string     `json:"id"`
	Title            string     `json:"title"`
	HostName         string     `json:"hostName"`
	AccessMode       AccessMode `json:"accessMode"`
	ParticipantCount int        `json:"participantCount"`
	CreatedAt        string     `json:"createdAt"`
}

// Device represents a meeting participant device stored exclusively in RAM.
type Device struct {
	ID          string          `json:"id"`
	Name        string          `json:"name"`
	Role        Role            `json:"role"`
	Status      DeviceStatus    `json:"status"`
	IP          string          `json:"ip"`
	PublicKey   RawECDSAP256JWK `json:"publicKey"`
	Fingerprint string          `json:"fingerprint"`
	SAS         []string        `json:"sas"`
	MeetingID   string          `json:"meetingId"`
	CreatedAt   time.Time       `json:"createdAt"`
	ApprovedAt  time.Time       `json:"approvedAt,omitempty"`
	pub         *ecdsa.PublicKey
}

// PublicDevice is the safe wire representation exposed to peers in the same meeting.
type PublicDevice struct {
	ID          string          `json:"id"`
	Name        string          `json:"name"`
	Role        Role            `json:"role"`
	Status      DeviceStatus    `json:"status"`
	Fingerprint string          `json:"fingerprint"`
	SAS         []string        `json:"sas"`
	PublicKey   RawECDSAP256JWK `json:"publicKey"`
	MeetingID   string          `json:"meetingId"`
}

// Session binds a bearer token to a device ID, meeting ID, and exact source IP address.
type Session struct {
	Token     string
	DeviceID  string
	MeetingID string
	Role      Role
	IP        string
	CreatedAt time.Time
}

type challenge struct {
	Nonce     []byte
	DeviceID  string
	IP        string
	ExpiresAt time.Time
}

type failBucket struct {
	count int
	reset time.Time
}

// Manager holds all meeting, device, challenge, and session state strictly in RAM.
type Manager struct {
	mu         sync.RWMutex
	meetings   map[string]*Meeting
	devices    map[string]*Device
	challenges map[string]*challenge
	sessions   map[string]*Session
	failures   map[string]*failBucket
	nowFn      func() time.Time
}

// NewManager initializes a fresh RAM-only zero-trust auth manager.
func NewManager() (*Manager, error) {
	return &Manager{
		meetings:   make(map[string]*Meeting),
		devices:    make(map[string]*Device),
		challenges: make(map[string]*challenge),
		sessions:   make(map[string]*Session),
		failures:   make(map[string]*failBucket),
		nowFn:      time.Now,
	}, nil
}

// IsValidAccessMode reports whether mode is supported.
func IsValidAccessMode(mode AccessMode) bool {
	return mode == AccessModeOpen || mode == AccessModeApproval
}

// CreateMeeting creates a new RAM-only meeting, registers the host device, and issues
// both a 256-bit hostToken (for meeting administration) and an initial session token.
func (m *Manager) CreateMeeting(title, hostName string, accessMode AccessMode, remoteIP string, jwk RawECDSAP256JWK) (*Meeting, MeetingSummary, PublicDevice, string, error) {
	if accessMode == "" {
		accessMode = AccessModeOpen
	}
	if !IsValidAccessMode(accessMode) {
		return nil, MeetingSummary{}, PublicDevice{}, "", ErrInvalidAccessMode
	}
	pub, fp, sas, err := parseAndFingerprintJWK(jwk)
	if err != nil {
		return nil, MeetingSummary{}, PublicDevice{}, "", err
	}

	title = truncate(strings.TrimSpace(title), 80)
	if title == "" {
		title = "Hearth Meeting"
	}
	hostName = truncate(strings.TrimSpace(hostName), 48)
	if hostName == "" {
		hostName = "Host"
	}

	meetingID, err := randomHex(6)
	if err != nil {
		return nil, MeetingSummary{}, PublicDevice{}, "", err
	}
	hostToken, err := randomHex(32)
	if err != nil {
		return nil, MeetingSummary{}, PublicDevice{}, "", err
	}
	inviteToken, err := randomBase64URL(24)
	if err != nil {
		return nil, MeetingSummary{}, PublicDevice{}, "", err
	}
	deviceID, err := randomHex(12)
	if err != nil {
		return nil, MeetingSummary{}, PublicDevice{}, "", err
	}
	sessionToken, err := randomHex(32)
	if err != nil {
		return nil, MeetingSummary{}, PublicDevice{}, "", err
	}

	now := m.nowFn().UTC()
	ip := normalizeIP(remoteIP)

	mtg := &Meeting{
		ID:           meetingID,
		Title:        title,
		HostName:     hostName,
		AccessMode:   accessMode,
		HostToken:    hostToken,
		InviteToken:  inviteToken,
		CreatedAt:    now,
		HostDeviceID: deviceID,
	}
	dev := &Device{
		ID:          deviceID,
		Name:        hostName,
		Role:        RoleHost,
		Status:      StatusApproved,
		IP:          ip,
		PublicKey:   jwk,
		Fingerprint: fp,
		SAS:         sas,
		MeetingID:   meetingID,
		CreatedAt:   now,
		ApprovedAt:  now,
		pub:         pub,
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	m.meetings[meetingID] = mtg
	m.devices[deviceID] = dev
	m.sessions[sessionToken] = &Session{
		Token:     sessionToken,
		DeviceID:  deviceID,
		MeetingID: meetingID,
		Role:      RoleHost,
		IP:        ip,
		CreatedAt: now,
	}

	mtgCopy := *mtg
	summary := m.meetingSummaryLocked(mtg)
	return &mtgCopy, summary, dev.toPublic(), sessionToken, nil
}

// GetMeeting returns a copy of the meeting and its public summary.
func (m *Manager) GetMeeting(meetingID string) (*Meeting, MeetingSummary, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	mtg, ok := m.meetings[meetingID]
	if !ok {
		return nil, MeetingSummary{}, false
	}
	cp := *mtg
	return &cp, m.meetingSummaryLocked(mtg), true
}

// MeetingSummaryFor returns the public summary for a meeting ID.
func (m *Manager) MeetingSummaryFor(meetingID string) (MeetingSummary, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	mtg, ok := m.meetings[meetingID]
	if !ok {
		return MeetingSummary{}, false
	}
	return m.meetingSummaryLocked(mtg), true
}

// ListMeetings returns public summaries for all active meetings sorted by creation time (newest first).
func (m *Manager) ListMeetings() []MeetingSummary {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]MeetingSummary, 0, len(m.meetings))
	for _, mtg := range m.meetings {
		out = append(out, m.meetingSummaryLocked(mtg))
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt > out[j].CreatedAt
	})
	return out
}

// UpdateMeeting updates mutable meeting properties and optionally rotates the invite token.
func (m *Manager) UpdateMeeting(meetingID string, title *string, accessMode *AccessMode, rotateInvite bool) (*Meeting, MeetingSummary, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	mtg, ok := m.meetings[meetingID]
	if !ok {
		return nil, MeetingSummary{}, ErrMeetingNotFound
	}
	if accessMode != nil {
		if !IsValidAccessMode(*accessMode) {
			return nil, MeetingSummary{}, ErrInvalidAccessMode
		}
		mtg.AccessMode = *accessMode
	}
	if title != nil {
		trimmed := truncate(strings.TrimSpace(*title), 80)
		if trimmed != "" {
			mtg.Title = trimmed
		}
	}
	if rotateInvite {
		tok, err := randomBase64URL(24)
		if err != nil {
			return nil, MeetingSummary{}, err
		}
		mtg.InviteToken = tok
	}
	cp := *mtg
	return &cp, m.meetingSummaryLocked(mtg), nil
}

// ValidateMeetingHostToken verifies the X-Host-Token header for a specific meeting in constant time.
func (m *Manager) ValidateMeetingHostToken(meetingID, token string) bool {
	if len(token) == 0 {
		return false
	}
	m.mu.RLock()
	mtg, ok := m.meetings[meetingID]
	if !ok {
		m.mu.RUnlock()
		return false
	}
	expected := mtg.HostToken
	m.mu.RUnlock()
	if len(token) != len(expected) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(token), []byte(expected)) == 1
}

// JoinMeeting registers a member device in a meeting.
// If the meeting's accessMode is "open", the device is auto-approved; if "approval", it enters as "pending".
// If inviteToken is non-empty, it must match the meeting's current invite token in constant time.
func (m *Manager) JoinMeeting(meetingID, name, inviteToken, remoteIP string, jwk RawECDSAP256JWK) (*PublicDevice, AccessMode, error) {
	ip := normalizeIP(remoteIP)

	m.mu.Lock()
	defer m.mu.Unlock()

	if m.isRateLimitedLocked(ip) {
		return nil, "", ErrRateLimited
	}
	m.cleanupExpiredLocked()

	mtg, ok := m.meetings[meetingID]
	if !ok {
		return nil, "", ErrMeetingNotFound
	}

	rawInvite := strings.TrimSpace(inviteToken)
	if rawInvite != "" {
		if len(rawInvite) != len(mtg.InviteToken) || subtle.ConstantTimeCompare([]byte(rawInvite), []byte(mtg.InviteToken)) != 1 {
			m.recordFailureLocked(ip)
			return nil, "", ErrInvalidInvite
		}
	}

	pub, fp, sas, err := parseAndFingerprintJWK(jwk)
	if err != nil {
		m.recordFailureLocked(ip)
		return nil, "", err
	}

	deviceID, err := randomHex(12)
	if err != nil {
		return nil, "", err
	}

	displayName := truncate(strings.TrimSpace(name), 48)
	if displayName == "" {
		displayName = "Participant"
	}

	now := m.nowFn().UTC()
	status := StatusPending
	var approvedAt time.Time
	if mtg.AccessMode == AccessModeOpen {
		status = StatusApproved
		approvedAt = now
	}

	dev := &Device{
		ID:          deviceID,
		Name:        displayName,
		Role:        RoleMember,
		Status:      status,
		IP:          ip,
		PublicKey:   jwk,
		Fingerprint: fp,
		SAS:         sas,
		MeetingID:   meetingID,
		CreatedAt:   now,
		ApprovedAt:  approvedAt,
		pub:         pub,
	}
	m.devices[deviceID] = dev
	pd := dev.toPublic()
	return &pd, mtg.AccessMode, nil
}

// DeviceStatusForIP returns a device's admission status only to the IP that registered it.
func (m *Manager) DeviceStatusForIP(meetingID, deviceID, remoteIP string) (DeviceStatus, Role, error) {
	ip := normalizeIP(remoteIP)
	m.mu.RLock()
	defer m.mu.RUnlock()

	if _, ok := m.meetings[meetingID]; !ok {
		return "", "", ErrMeetingNotFound
	}
	dev, ok := m.devices[deviceID]
	if !ok || dev.MeetingID != meetingID {
		return "", "", ErrDeviceNotFound
	}
	if dev.IP != ip {
		return "", "", ErrIPMismatch
	}
	return dev.Status, dev.Role, nil
}

// ListMeetingDevices returns all devices registered to the specified meeting.
func (m *Manager) ListMeetingDevices(meetingID string) ([]PublicDevice, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if _, ok := m.meetings[meetingID]; !ok {
		return nil, ErrMeetingNotFound
	}
	out := make([]PublicDevice, 0)
	for _, dev := range m.devices {
		if dev.MeetingID == meetingID {
			out = append(out, dev.toPublic())
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Role != out[j].Role {
			return out[i].Role == RoleHost
		}
		return out[i].Name < out[j].Name
	})
	return out, nil
}

// ApproveDevice transitions a pending member device in the given meeting into approved state.
func (m *Manager) ApproveDevice(meetingID, deviceID string) (*PublicDevice, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.meetings[meetingID]; !ok {
		return nil, ErrMeetingNotFound
	}
	dev, ok := m.devices[deviceID]
	if !ok || dev.MeetingID != meetingID {
		return nil, ErrDeviceNotFound
	}
	if dev.Role == RoleHost {
		return nil, ErrForbidden
	}
	dev.Status = StatusApproved
	dev.ApprovedAt = m.nowFn().UTC()
	pd := dev.toPublic()
	return &pd, nil
}

// RejectDevice marks a pending member device rejected, invalidates its sessions, and removes it.
func (m *Manager) RejectDevice(meetingID, deviceID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.meetings[meetingID]; !ok {
		return ErrMeetingNotFound
	}
	dev, ok := m.devices[deviceID]
	if !ok || dev.MeetingID != meetingID {
		return ErrDeviceNotFound
	}
	if dev.Role == RoleHost {
		return ErrForbidden
	}
	dev.Status = StatusRejected
	m.revokeSessionsForDeviceLocked(deviceID)
	delete(m.devices, deviceID)
	return nil
}

// RevokeDevice removes a member device and invalidates all of its sessions and challenges.
func (m *Manager) RevokeDevice(meetingID, deviceID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.meetings[meetingID]; !ok {
		return ErrMeetingNotFound
	}
	dev, ok := m.devices[deviceID]
	if !ok || dev.MeetingID != meetingID {
		return ErrDeviceNotFound
	}
	if dev.Role == RoleHost {
		return ErrForbidden
	}
	dev.Status = StatusRevoked
	m.revokeSessionsForDeviceLocked(deviceID)
	delete(m.devices, deviceID)
	return nil
}

// EndMeeting destroys a meeting and removes all of its devices, challenges, and sessions.
func (m *Manager) EndMeeting(meetingID string) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.meetings[meetingID]; !ok {
		return 0, ErrMeetingNotFound
	}
	removed := 0
	for id, dev := range m.devices {
		if dev.MeetingID == meetingID {
			m.revokeSessionsForDeviceLocked(id)
			delete(m.devices, id)
			removed++
		}
	}
	delete(m.meetings, meetingID)
	return removed, nil
}

// PanicRevokeAll immediately wipes all meetings, devices, challenges, and sessions from RAM.
func (m *Manager) PanicRevokeAll() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	removed := len(m.devices)
	clear(m.meetings)
	clear(m.devices)
	clear(m.sessions)
	clear(m.challenges)
	return removed
}

// IssueChallenge creates a single-use random nonce for an approved device matching remoteIP.
func (m *Manager) IssueChallenge(deviceID, remoteIP string) (string, error) {
	ip := normalizeIP(remoteIP)
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	nonceB64 := base64.RawURLEncoding.EncodeToString(nonce)

	m.mu.Lock()
	defer m.mu.Unlock()
	m.cleanupExpiredLocked()

	dev, ok := m.devices[deviceID]
	if !ok {
		return "", ErrDeviceNotFound
	}
	if dev.Status != StatusApproved {
		return "", ErrDeviceNotAllowed
	}
	if dev.IP != ip {
		return "", ErrIPMismatch
	}
	m.challenges[nonceB64] = &challenge{
		Nonce:     nonce,
		DeviceID:  deviceID,
		IP:        ip,
		ExpiresAt: m.nowFn().UTC().Add(DefaultChallengeTTL),
	}
	return nonceB64, nil
}

// VerifyChallenge verifies an ECDSA P-256 SHA-256 signature (raw IEEE-P1363 64-byte or ASN.1 DER)
// over the challenge nonce and issues an IP-bound RAM-only session token.
func (m *Manager) VerifyChallenge(deviceID, remoteIP, nonceB64, sigB64 string) (*PublicDevice, string, error) {
	ip := normalizeIP(remoteIP)

	sig, err := decodeFlexBase64(sigB64)
	if err != nil {
		return nil, "", ErrInvalidSignature
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	m.cleanupExpiredLocked()

	if m.isRateLimitedLocked(ip) {
		return nil, "", ErrRateLimited
	}

	ch, ok := m.challenges[nonceB64]
	if !ok || ch.DeviceID != deviceID || ch.IP != ip || m.nowFn().UTC().After(ch.ExpiresAt) {
		m.recordFailureLocked(ip)
		return nil, "", ErrInvalidChallenge
	}
	// Single-use challenge nonce.
	delete(m.challenges, nonceB64)

	dev, ok := m.devices[deviceID]
	if !ok || dev.Status != StatusApproved {
		return nil, "", ErrDeviceNotAllowed
	}

	digest := sha256.Sum256(ch.Nonce)
	if !verifyECDSASig(dev.pub, digest[:], sig) {
		m.recordFailureLocked(ip)
		return nil, "", ErrInvalidSignature
	}

	token, err := randomHex(32)
	if err != nil {
		return nil, "", err
	}
	m.sessions[token] = &Session{
		Token:     token,
		DeviceID:  dev.ID,
		MeetingID: dev.MeetingID,
		Role:      dev.Role,
		IP:        ip,
		CreatedAt: m.nowFn().UTC(),
	}
	pd := dev.toPublic()
	return &pd, token, nil
}

// ValidateSession verifies a bearer session token in constant time and enforces client IP binding.
func (m *Manager) ValidateSession(token, remoteIP string) (*Session, *PublicDevice, error) {
	ip := normalizeIP(remoteIP)
	if len(token) == 0 {
		return nil, nil, ErrInvalidSession
	}

	m.mu.RLock()
	defer m.mu.RUnlock()

	var matched *Session
	for stored, sess := range m.sessions {
		if len(stored) == len(token) && subtle.ConstantTimeCompare([]byte(stored), []byte(token)) == 1 {
			matched = sess
		}
	}
	if matched == nil {
		return nil, nil, ErrInvalidSession
	}
	if matched.IP != ip {
		return nil, nil, ErrIPMismatch
	}
	dev, ok := m.devices[matched.DeviceID]
	if !ok || dev.Status != StatusApproved {
		return nil, nil, ErrDeviceNotAllowed
	}
	sessCopy := *matched
	pd := dev.toPublic()
	return &sessCopy, &pd, nil
}

// Logout invalidates the given session token.
func (m *Manager) Logout(token string) {
	_, _ = m.LogoutWithSession(token)
}

// LogoutWithSession removes the session token and returns a copy of the removed session, if present.
func (m *Manager) LogoutWithSession(token string) (*Session, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	sess, ok := m.sessions[token]
	if !ok {
		return nil, false
	}
	cp := *sess
	delete(m.sessions, token)
	return &cp, true
}

func (m *Manager) meetingSummaryLocked(mtg *Meeting) MeetingSummary {
	count := 0
	for _, dev := range m.devices {
		if dev.MeetingID == mtg.ID && dev.Status == StatusApproved {
			count++
		}
	}
	return MeetingSummary{
		ID:               mtg.ID,
		Title:            mtg.Title,
		HostName:         mtg.HostName,
		AccessMode:       mtg.AccessMode,
		ParticipantCount: count,
		CreatedAt:        mtg.CreatedAt.UTC().Format(time.RFC3339),
	}
}

func (m *Manager) revokeSessionsForDeviceLocked(deviceID string) {
	for tok, sess := range m.sessions {
		if sess.DeviceID == deviceID {
			delete(m.sessions, tok)
		}
	}
	for nonce, ch := range m.challenges {
		if ch.DeviceID == deviceID {
			delete(m.challenges, nonce)
		}
	}
}

func (m *Manager) cleanupExpiredLocked() {
	now := m.nowFn().UTC()
	for nonce, ch := range m.challenges {
		if now.After(ch.ExpiresAt) {
			delete(m.challenges, nonce)
		}
	}
	for ip, b := range m.failures {
		if now.After(b.reset) {
			delete(m.failures, ip)
		}
	}
}

func (m *Manager) isRateLimitedLocked(ip string) bool {
	b, ok := m.failures[ip]
	if !ok {
		return false
	}
	if m.nowFn().UTC().After(b.reset) {
		delete(m.failures, ip)
		return false
	}
	return b.count >= MaxFailedAttempts
}

func (m *Manager) recordFailureLocked(ip string) {
	now := m.nowFn().UTC()
	b, ok := m.failures[ip]
	if !ok || now.After(b.reset) {
		m.failures[ip] = &failBucket{count: 1, reset: now.Add(RateLimitWindow)}
		return
	}
	b.count++
}

func (d *Device) toPublic() PublicDevice {
	return PublicDevice{
		ID:          d.ID,
		Name:        d.Name,
		Role:        d.Role,
		Status:      d.Status,
		Fingerprint: d.Fingerprint,
		SAS:         append([]string(nil), d.SAS...),
		PublicKey:   d.PublicKey,
		MeetingID:   d.MeetingID,
	}
}

func parseAndFingerprintJWK(jwk RawECDSAP256JWK) (*ecdsa.PublicKey, string, []string, error) {
	if jwk.Kty != "EC" || jwk.Crv != "P-256" {
		return nil, "", nil, ErrInvalidPublicKey
	}
	xb, err := base64.RawURLEncoding.DecodeString(jwk.X)
	if err != nil || len(xb) != 32 {
		return nil, "", nil, ErrInvalidPublicKey
	}
	yb, err := base64.RawURLEncoding.DecodeString(jwk.Y)
	if err != nil || len(yb) != 32 {
		return nil, "", nil, ErrInvalidPublicKey
	}
	x := new(big.Int).SetBytes(xb)
	y := new(big.Int).SetBytes(yb)
	curve := elliptic.P256()
	if !curve.IsOnCurve(x, y) {
		return nil, "", nil, ErrInvalidPublicKey
	}

	h := sha256.New()
	h.Write([]byte(jwk.X))
	h.Write([]byte("|"))
	h.Write([]byte(jwk.Y))
	sum := h.Sum(nil)

	fp := strings.ToUpper(hex.EncodeToString(sum[:4]))
	sas := []string{
		SASEmojis[int(sum[0])%len(SASEmojis)],
		SASEmojis[int(sum[1])%len(SASEmojis)],
		SASEmojis[int(sum[2])%len(SASEmojis)],
		SASEmojis[int(sum[3])%len(SASEmojis)],
	}
	return &ecdsa.PublicKey{Curve: curve, X: x, Y: y}, fp, sas, nil
}

func verifyECDSASig(pub *ecdsa.PublicKey, digest, sig []byte) bool {
	if pub == nil || len(sig) == 0 {
		return false
	}
	// WebCrypto ECDSA.sign returns raw IEEE-P1363 (64 bytes: r || s for P-256).
	if len(sig) == 64 {
		r := new(big.Int).SetBytes(sig[:32])
		s := new(big.Int).SetBytes(sig[32:64])
		if ecdsa.Verify(pub, digest, r, s) {
			return true
		}
	}
	// Also accept standard ASN.1 DER signatures.
	return ecdsa.VerifyASN1(pub, digest, sig)
}

func decodeFlexBase64(s string) ([]byte, error) {
	if b, err := base64.RawURLEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	if b, err := base64.URLEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.StdEncoding.DecodeString(s)
}

func randomHex(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func randomBase64URL(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func normalizeIP(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err == nil {
		addr = host
	}
	ip := net.ParseIP(strings.TrimSpace(addr))
	if ip == nil {
		return strings.TrimSpace(addr)
	}
	if ip4 := ip.To4(); ip4 != nil {
		return ip4.String()
	}
	return ip.String()
}

func truncate(s string, max int) string {
	r := []rune(s)
	if len(r) > max {
		return string(r[:max])
	}
	return s
}
