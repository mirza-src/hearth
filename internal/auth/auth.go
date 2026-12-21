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
	"fmt"
	"math/big"
	"net"
	"strings"
	"sync"
	"time"
)

// Role defines a device's least-privilege permissions inside the LAN session.
type Role string

const (
	RoleHost   Role = "host"
	RoleViewer Role = "viewer"
	RoleCamera Role = "camera"
	RoleCaller Role = "caller"
)

// DeviceStatus represents the pairing approval state of a device.
type DeviceStatus string

const (
	StatusPending  DeviceStatus = "pending"
	StatusApproved DeviceStatus = "approved"
	StatusRejected DeviceStatus = "rejected"
)

const (
	DefaultInviteTTL    = 120 * time.Second
	DefaultChallengeTTL = 30 * time.Second
	MaxFailedAttempts   = 5
	RateLimitWindow     = 5 * time.Minute
	crockfordAlphabet   = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
)

var (
	ErrInvalidRole      = errors.New("invalid role")
	ErrInvalidPublicKey = errors.New("invalid ECDSA P-256 public key")
	ErrInvalidInvite    = errors.New("invalid or expired pairing code")
	ErrRateLimited      = errors.New("too many failed attempts, try again later")
	ErrDeviceNotFound   = errors.New("device not found")
	ErrDeviceNotAllowed = errors.New("device is not approved")
	ErrInvalidChallenge = errors.New("invalid or expired challenge")
	ErrInvalidSignature = errors.New("invalid ECDSA signature")
	ErrInvalidSession   = errors.New("invalid session")
	ErrIPMismatch       = errors.New("client IP mismatch")
	ErrForbidden        = errors.New("forbidden")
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

// Invite is a single-use short-lived pairing invitation issued by the Host PC.
type Invite struct {
	ID          string    `json:"id"`
	Code        string    `json:"code"`
	QRToken     string    `json:"qrToken"`
	Role        Role      `json:"role"`
	AutoApprove bool      `json:"autoApprove"`
	ExpiresAt   time.Time `json:"expiresAt"`
	used        bool
}

// Device represents a paired or pending device stored exclusively in RAM.
type Device struct {
	ID          string          `json:"id"`
	Name        string          `json:"name"`
	Role        Role            `json:"role"`
	Status      DeviceStatus    `json:"status"`
	IP          string          `json:"ip"`
	PublicKey   RawECDSAP256JWK `json:"publicKey"`
	Fingerprint string          `json:"fingerprint"`
	SAS         []string        `json:"sas"`
	CreatedAt   time.Time       `json:"createdAt"`
	ApprovedAt  time.Time       `json:"approvedAt,omitempty"`
	pub         *ecdsa.PublicKey
}

// PublicDevice is the safe wire representation exposed to permitted peers.
type PublicDevice struct {
	ID          string          `json:"id"`
	Name        string          `json:"name"`
	Role        Role            `json:"role"`
	Status      DeviceStatus    `json:"status"`
	IP          string          `json:"ip,omitempty"`
	PublicKey   RawECDSAP256JWK `json:"publicKey"`
	Fingerprint string          `json:"fingerprint"`
	SAS         []string        `json:"sas"`
}

// Session binds a bearer token to a device ID and its exact source IP address.
type Session struct {
	Token     string
	DeviceID  string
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

// Manager holds all pairing, device, challenge, and session state strictly in RAM.
type Manager struct {
	mu         sync.RWMutex
	hostToken  string
	invites    map[string]*Invite
	devices    map[string]*Device
	challenges map[string]*challenge
	sessions   map[string]*Session
	failures   map[string]*failBucket
	nowFn      func() time.Time
}

// NewManager initializes a fresh RAM-only zero-trust auth manager.
func NewManager() (*Manager, error) {
	hostToken, err := randomHex(32)
	if err != nil {
		return nil, fmt.Errorf("generate host token: %w", err)
	}
	return &Manager{
		hostToken:  hostToken,
		invites:    make(map[string]*Invite),
		devices:    make(map[string]*Device),
		challenges: make(map[string]*challenge),
		sessions:   make(map[string]*Session),
		failures:   make(map[string]*failBucket),
		nowFn:      time.Now,
	}, nil
}

// HostToken returns the RAM-only admin secret printed at startup for loopback control.
func (m *Manager) HostToken() string {
	return m.hostToken
}

// ValidateHostToken verifies the X-Host-Token header in constant time.
func (m *Manager) ValidateHostToken(token string) bool {
	if len(token) == 0 || len(token) != len(m.hostToken) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(token), []byte(m.hostToken)) == 1
}

// IsValidPairRole reports whether role can be assigned to a remote paired device.
func IsValidPairRole(role Role) bool {
	return role == RoleCamera || role == RoleCaller || role == RoleViewer
}

// CreateHostSession registers the local loopback Host TV/Admin browser identity.
func (m *Manager) CreateHostSession(remoteIP string, name string, jwk RawECDSAP256JWK) (*PublicDevice, string, error) {
	if !isLoopbackIP(remoteIP) {
		return nil, "", ErrForbidden
	}
	pub, fp, sas, err := parseAndFingerprintJWK(jwk)
	if err != nil {
		return nil, "", err
	}
	if strings.TrimSpace(name) == "" {
		name = "Host TV Wall"
	}
	id, err := randomHex(12)
	if err != nil {
		return nil, "", err
	}
	token, err := randomHex(32)
	if err != nil {
		return nil, "", err
	}

	now := m.nowFn().UTC()
	dev := &Device{
		ID:          id,
		Name:        truncate(name, 48),
		Role:        RoleHost,
		Status:      StatusApproved,
		IP:          normalizeIP(remoteIP),
		PublicKey:   jwk,
		Fingerprint: fp,
		SAS:         sas,
		CreatedAt:   now,
		ApprovedAt:  now,
		pub:         pub,
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	m.devices[id] = dev
	m.sessions[token] = &Session{
		Token:     token,
		DeviceID:  id,
		Role:      RoleHost,
		IP:        dev.IP,
		CreatedAt: now,
	}
	pd := dev.toPublic(true)
	return &pd, token, nil
}

// CreateInvite issues a single-use pairing code and QR token.
func (m *Manager) CreateInvite(role Role, autoApprove bool, ttl time.Duration) (*Invite, error) {
	if !IsValidPairRole(role) {
		return nil, ErrInvalidRole
	}
	if ttl <= 0 {
		ttl = DefaultInviteTTL
	}
	id, err := randomHex(8)
	if err != nil {
		return nil, err
	}
	code, err := generatePairCode()
	if err != nil {
		return nil, err
	}
	qrToken, err := randomBase64URL(32)
	if err != nil {
		return nil, err
	}

	inv := &Invite{
		ID:          id,
		Code:        code,
		QRToken:     qrToken,
		Role:        role,
		AutoApprove: autoApprove,
		ExpiresAt:   m.nowFn().UTC().Add(ttl),
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	m.cleanupExpiredLocked()
	m.invites[id] = inv
	cp := *inv
	return &cp, nil
}

// RequestPair validates a single-use invite, registers the device's ECDSA public key,
// and marks it pending (or approved if the invite allowed QR auto-approval).
func (m *Manager) RequestPair(codeOrToken, deviceName, remoteIP string, jwk RawECDSAP256JWK) (*PublicDevice, error) {
	ip := normalizeIP(remoteIP)

	m.mu.Lock()
	defer m.mu.Unlock()

	if m.isRateLimitedLocked(ip) {
		return nil, ErrRateLimited
	}
	m.cleanupExpiredLocked()

	matched := m.findValidInviteLocked(codeOrToken)
	if matched == nil {
		m.recordFailureLocked(ip)
		return nil, ErrInvalidInvite
	}

	pub, fp, sas, err := parseAndFingerprintJWK(jwk)
	if err != nil {
		m.recordFailureLocked(ip)
		return nil, err
	}

	id, err := randomHex(12)
	if err != nil {
		return nil, err
	}

	// Single-use invite is burned immediately on match so it can never be replayed.
	matched.used = true
	delete(m.invites, matched.ID)

	name := truncate(strings.TrimSpace(deviceName), 48)
	if name == "" {
		name = "LanLens Device"
	}

	now := m.nowFn().UTC()
	status := StatusPending
	var approvedAt time.Time
	if matched.AutoApprove {
		status = StatusApproved
		approvedAt = now
	}

	dev := &Device{
		ID:          id,
		Name:        name,
		Role:        matched.Role,
		Status:      status,
		IP:          ip,
		PublicKey:   jwk,
		Fingerprint: fp,
		SAS:         sas,
		CreatedAt:   now,
		ApprovedAt:  approvedAt,
		pub:         pub,
	}
	m.devices[id] = dev
	pd := dev.toPublic(true)
	return &pd, nil
}

// DeviceStatusForIP returns a device's pairing status only to the IP that requested it.
func (m *Manager) DeviceStatusForIP(deviceID, remoteIP string) (DeviceStatus, Role, error) {
	ip := normalizeIP(remoteIP)
	m.mu.RLock()
	defer m.mu.RUnlock()

	dev, ok := m.devices[deviceID]
	if !ok {
		return "", "", ErrDeviceNotFound
	}
	if dev.IP != ip {
		return "", "", ErrIPMismatch
	}
	return dev.Status, dev.Role, nil
}

// ApproveDevice transitions a pending device into approved state.
func (m *Manager) ApproveDevice(deviceID string) (*PublicDevice, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	dev, ok := m.devices[deviceID]
	if !ok {
		return nil, ErrDeviceNotFound
	}
	if dev.Role == RoleHost {
		return nil, ErrForbidden
	}
	dev.Status = StatusApproved
	dev.ApprovedAt = m.nowFn().UTC()
	pd := dev.toPublic(true)
	return &pd, nil
}

// RejectDevice marks and removes a pending device.
func (m *Manager) RejectDevice(deviceID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	dev, ok := m.devices[deviceID]
	if !ok {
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

// RevokeDevice immediately removes a device and invalidates all of its sessions and challenges.
func (m *Manager) RevokeDevice(deviceID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	dev, ok := m.devices[deviceID]
	if !ok {
		return ErrDeviceNotFound
	}
	if dev.Role == RoleHost {
		return ErrForbidden
	}
	m.revokeSessionsForDeviceLocked(deviceID)
	delete(m.devices, deviceID)
	return nil
}

// PanicRevokeAll immediately wipes all non-host devices, invites, challenges, and sessions.
func (m *Manager) PanicRevokeAll() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	removed := 0
	for id, dev := range m.devices {
		if dev.Role == RoleHost {
			continue
		}
		delete(m.devices, id)
		removed++
	}
	for tok, sess := range m.sessions {
		if sess.Role != RoleHost {
			delete(m.sessions, tok)
		}
	}
	clear(m.invites)
	clear(m.challenges)
	return removed
}

// ListDevices returns all devices for the loopback Host Admin view.
func (m *Manager) ListDevices() []PublicDevice {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]PublicDevice, 0, len(m.devices))
	for _, dev := range m.devices {
		out = append(out, dev.toPublic(true))
	}
	return out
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
		Role:      dev.Role,
		IP:        ip,
		CreatedAt: m.nowFn().UTC(),
	}
	pd := dev.toPublic(false)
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
	pd := dev.toPublic(false)
	return &sessCopy, &pd, nil
}

// Logout invalidates the given session token.
func (m *Manager) Logout(token string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.sessions, token)
}

func (m *Manager) findValidInviteLocked(codeOrToken string) *Invite {
	raw := strings.TrimSpace(codeOrToken)
	if raw == "" {
		return nil
	}
	normalizedCode := strings.ToUpper(strings.ReplaceAll(strings.ReplaceAll(raw, "-", ""), " ", ""))
	now := m.nowFn().UTC()

	var match *Invite
	for _, inv := range m.invites {
		if inv.used || now.After(inv.ExpiresAt) {
			continue
		}
		invCode := strings.ReplaceAll(inv.Code, "-", "")
		if len(inv.QRToken) == len(raw) && subtle.ConstantTimeCompare([]byte(inv.QRToken), []byte(raw)) == 1 {
			match = inv
		}
		if len(invCode) == len(normalizedCode) && subtle.ConstantTimeCompare([]byte(invCode), []byte(normalizedCode)) == 1 {
			match = inv
		}
	}
	return match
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
	for id, inv := range m.invites {
		if inv.used || now.After(inv.ExpiresAt) {
			delete(m.invites, id)
		}
	}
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

func (d *Device) toPublic(includeIP bool) PublicDevice {
	pd := PublicDevice{
		ID:          d.ID,
		Name:        d.Name,
		Role:        d.Role,
		Status:      d.Status,
		PublicKey:   d.PublicKey,
		Fingerprint: d.Fingerprint,
		SAS:         append([]string(nil), d.SAS...),
	}
	if includeIP {
		pd.IP = d.IP
	}
	return pd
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

func generatePairCode() (string, error) {
	buf := make([]byte, 8)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	var out strings.Builder
	for i := 0; i < 8; i++ {
		if i == 4 {
			out.WriteByte('-')
		}
		out.WriteByte(crockfordAlphabet[int(buf[i])%len(crockfordAlphabet)])
	}
	return out.String(), nil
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

func isLoopbackIP(addr string) bool {
	ip := net.ParseIP(normalizeIP(addr))
	return ip != nil && ip.IsLoopback()
}

func truncate(s string, max int) string {
	r := []rune(s)
	if len(r) > max {
		return string(r[:max])
	}
	return s
}
