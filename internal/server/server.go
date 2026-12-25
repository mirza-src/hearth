package server

import (
	"encoding/json"
	"errors"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/coder/websocket"
	"github.com/mirza-src/hearth/internal/auth"
	"github.com/mirza-src/hearth/internal/certs"
	"github.com/mirza-src/hearth/internal/netinfo"
	"github.com/mirza-src/hearth/internal/signaling"
)

// Config configures the Hearth HTTP/HTTPS and WebSocket signaling server.
type Config struct {
	Port       int
	StrictE2EE bool
	NoTLS      bool
	PublicURL  string
	BasePath   string
	WSURL      string
	WSOrigins  []string
	TrustProxy []*net.IPNet
	ICEServers []string
	Auth       *auth.Manager
	Hub        *signaling.Hub
	Certs      *certs.Bundle
	NetInfo    netinfo.Info
	StartedAt  time.Time
}

// Server serves the embedded PWA, zero-trust meeting/auth REST API,
// and RAM-only WebSocket signaling hub.
type Server struct {
	cfg     Config
	mux     *http.ServeMux
	handler http.Handler
	web     fs.FS
}

// New constructs a configured Hearth HTTP server handler.
func New(cfg Config) (*Server, error) {
	if cfg.StartedAt.IsZero() {
		cfg.StartedAt = time.Now().UTC()
	}
	cfg.BasePath = NormalizeBasePath(cfg.BasePath)
	cfg.PublicURL = strings.TrimRight(strings.TrimSpace(cfg.PublicURL), "/")
	cfg.WSURL = strings.TrimSpace(cfg.WSURL)
	if cfg.ICEServers == nil {
		cfg.ICEServers = []string{}
	}

	sub, err := webFS()
	if err != nil {
		return nil, err
	}
	s := &Server{
		cfg: cfg,
		mux: http.NewServeMux(),
		web: sub,
	}
	s.routes()
	h := stripBasePath(cfg.BasePath, s.mux)
	s.handler = securityHeaders(h, cfg)
	return s, nil
}

// Handler returns the root http.Handler with base-path stripping and security headers applied.
func (s *Server) Handler() http.Handler {
	return s.handler
}

// WebSocketHandler returns a standalone handler for mounting on a dedicated WS listener port.
func (s *Server) WebSocketHandler() http.Handler {
	return http.HandlerFunc(s.handleWS)
}

func (s *Server) routes() {
	// Public config & health endpoints.
	s.mux.HandleFunc("GET /api/health", s.handleHealth)
	s.mux.HandleFunc("GET /api/config", s.handleConfig)
	s.mux.HandleFunc("GET /ca.crt", s.handleCACert)
	s.mux.HandleFunc("GET /hearth-ca.mobileconfig", s.handleAppleProfile)

	// Meetings & participant admission endpoints.
	s.mux.HandleFunc("GET /api/meetings", s.handleListMeetings)
	s.mux.HandleFunc("POST /api/meetings", s.handleCreateMeeting)
	s.mux.HandleFunc("POST /api/meetings/{id}/join", s.handleJoinMeeting)
	s.mux.HandleFunc("GET /api/meetings/{id}/status", s.handleMeetingStatus)

	// Auth challenge/response & logout endpoints.
	s.mux.HandleFunc("POST /api/auth/challenge", s.handleAuthChallenge)
	s.mux.HandleFunc("POST /api/auth/verify", s.handleAuthVerify)
	s.mux.HandleFunc("POST /api/auth/logout", s.handleLogout)

	// Meeting host control endpoints (authenticated via X-Host-Token).
	s.mux.HandleFunc("PATCH /api/meetings/{id}", s.requireMeetingHost(s.handleUpdateMeeting))
	s.mux.HandleFunc("GET /api/meetings/{id}/participants", s.requireMeetingHost(s.handleListParticipants))
	s.mux.HandleFunc("POST /api/meetings/{id}/participants/{deviceId}/approve", s.requireMeetingHost(s.handleApproveParticipant))
	s.mux.HandleFunc("POST /api/meetings/{id}/participants/{deviceId}/reject", s.requireMeetingHost(s.handleRejectParticipant))
	s.mux.HandleFunc("POST /api/meetings/{id}/participants/{deviceId}/revoke", s.requireMeetingHost(s.handleRevokeParticipant))
	s.mux.HandleFunc("POST /api/meetings/{id}/end", s.requireMeetingHost(s.handleEndMeeting))

	// WebSocket signaling endpoint.
	s.mux.HandleFunc("GET /ws", s.handleWS)

	// Static embedded PWA fallback.
	s.mux.HandleFunc("GET /", s.handleStatic)
}

func (s *Server) requireMeetingHost(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		meetingID := r.PathValue("id")
		tok := r.Header.Get("X-Host-Token")
		if !s.cfg.Auth.ValidateMeetingHostToken(meetingID, tok) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "invalid host token"})
			return
		}
		next(w, r)
	}
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":     "ok",
		"strictE2EE": s.cfg.StrictE2EE,
		"storage":    "none",
	})
}

func (s *Server) handleConfig(w http.ResponseWriter, r *http.Request) {
	scheme, host := extractSchemeHost(r, s.cfg.TrustProxy)
	publicURL := s.cfg.PublicURL
	if publicURL == "" && host != "" {
		publicURL = scheme + "://" + host + s.cfg.BasePath
	}

	// Only advertise an explicit wsUrl (e.g., separate WebSocket listener via --ws-url).
	// When empty, Web/Flutter clients derive the URL from their current page/base URL so
	// subpath reverse proxies like /hearth/ resolve to /hearth/ws automatically.
	wsURL := s.cfg.WSURL

	basePathOut := s.cfg.BasePath
	if basePathOut == "" {
		basePathOut = "/"
	}

	caFP := ""
	if s.cfg.Certs != nil {
		caFP = s.cfg.Certs.Fingerprint
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"wsUrl":         wsURL,
		"publicUrl":     publicURL,
		"basePath":      basePathOut,
		"strictE2EE":    s.cfg.StrictE2EE,
		"tlsEnabled":    !s.cfg.NoTLS,
		"caFingerprint": caFP,
		"iceServers":    s.cfg.ICEServers,
	})
}

func (s *Server) handleCACert(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Certs == nil || len(s.cfg.Certs.CAPEM) == 0 {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/x-x509-ca-cert")
	w.Header().Set("Content-Disposition", `attachment; filename="hearth-root-ca.crt"`)
	_, _ = w.Write(s.cfg.Certs.CAPEM)
}

func (s *Server) handleAppleProfile(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Certs == nil || len(s.cfg.Certs.CAPEM) == 0 {
		http.NotFound(w, r)
		return
	}
	profile := certs.AppleMobileConfig(s.cfg.Certs.CAPEM)
	w.Header().Set("Content-Type", "application/x-apple-aspen-config")
	w.Header().Set("Content-Disposition", `attachment; filename="hearth-ca.mobileconfig"`)
	_, _ = w.Write(profile)
}

func (s *Server) handleListMeetings(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"meetings": s.cfg.Auth.ListMeetings(),
	})
}

func (s *Server) handleCreateMeeting(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Title      string               `json:"title"`
		HostName   string               `json:"hostName"`
		AccessMode auth.AccessMode      `json:"accessMode"`
		PublicKey  auth.RawECDSAP256JWK `json:"publicKey"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	clientIP := extractClientIP(r, s.cfg.TrustProxy)
	mtg, summary, dev, sessionToken, err := s.cfg.Auth.CreateMeeting(req.Title, req.HostName, req.AccessMode, clientIP, req.PublicKey)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	joinURL := s.buildJoinURL(r, mtg.ID, mtg.InviteToken)
	writeJSON(w, http.StatusOK, map[string]any{
		"meeting":     summary,
		"hostToken":   mtg.HostToken,
		"token":       sessionToken,
		"device":      dev,
		"inviteToken": mtg.InviteToken,
		"joinUrl":     joinURL,
	})
}

func (s *Server) handleJoinMeeting(w http.ResponseWriter, r *http.Request) {
	meetingID := r.PathValue("id")
	var req struct {
		Name        string               `json:"name"`
		InviteToken string               `json:"inviteToken"`
		PublicKey   auth.RawECDSAP256JWK `json:"publicKey"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	clientIP := extractClientIP(r, s.cfg.TrustProxy)
	dev, mode, err := s.cfg.Auth.JoinMeeting(meetingID, req.Name, req.InviteToken, clientIP, req.PublicKey)
	if err != nil {
		status := http.StatusUnauthorized
		switch {
		case errors.Is(err, auth.ErrMeetingNotFound):
			status = http.StatusNotFound
		case errors.Is(err, auth.ErrRateLimited):
			status = http.StatusTooManyRequests
		case errors.Is(err, auth.ErrInvalidPublicKey):
			status = http.StatusBadRequest
		}
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}

	if dev.Status == auth.StatusPending {
		s.cfg.Hub.BroadcastHostEvent(meetingID, "join-pending", dev)
	}
	if list, err := s.enrichParticipants(meetingID); err == nil {
		s.cfg.Hub.BroadcastHostEvent(meetingID, "participant-list", list)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"device":     dev,
		"accessMode": mode,
	})
}

func (s *Server) handleMeetingStatus(w http.ResponseWriter, r *http.Request) {
	meetingID := r.PathValue("id")
	deviceID := strings.TrimSpace(r.URL.Query().Get("deviceId"))
	if deviceID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing deviceId"})
		return
	}
	clientIP := extractClientIP(r, s.cfg.TrustProxy)
	status, role, err := s.cfg.Auth.DeviceStatusForIP(meetingID, deviceID, clientIP)
	if err != nil {
		switch {
		case errors.Is(err, auth.ErrIPMismatch):
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
		default:
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		}
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status": status,
		"role":   role,
	})
}

func (s *Server) handleUpdateMeeting(w http.ResponseWriter, r *http.Request) {
	meetingID := r.PathValue("id")
	var req struct {
		Title        *string          `json:"title"`
		AccessMode   *auth.AccessMode `json:"accessMode"`
		RotateInvite bool             `json:"rotateInvite"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	mtg, summary, err := s.cfg.Auth.UpdateMeeting(meetingID, req.Title, req.AccessMode, req.RotateInvite)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, auth.ErrMeetingNotFound) {
			status = http.StatusNotFound
		}
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}
	s.cfg.Hub.BroadcastHostEvent(meetingID, "meeting-updated", summary)
	joinURL := s.buildJoinURL(r, mtg.ID, mtg.InviteToken)
	writeJSON(w, http.StatusOK, map[string]any{
		"meeting":     summary,
		"inviteToken": mtg.InviteToken,
		"joinUrl":     joinURL,
	})
}

func (s *Server) handleListParticipants(w http.ResponseWriter, r *http.Request) {
	meetingID := r.PathValue("id")
	list, err := s.enrichParticipants(meetingID)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"participants": list,
	})
}

func (s *Server) handleApproveParticipant(w http.ResponseWriter, r *http.Request) {
	meetingID := r.PathValue("id")
	deviceID := r.PathValue("deviceId")
	dev, err := s.cfg.Auth.ApproveDevice(meetingID, deviceID)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
		return
	}
	if list, err := s.enrichParticipants(meetingID); err == nil {
		s.cfg.Hub.BroadcastHostEvent(meetingID, "participant-list", list)
	}
	writeJSON(w, http.StatusOK, map[string]any{"device": dev})
}

func (s *Server) handleRejectParticipant(w http.ResponseWriter, r *http.Request) {
	meetingID := r.PathValue("id")
	deviceID := r.PathValue("deviceId")
	if err := s.cfg.Auth.RejectDevice(meetingID, deviceID); err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
		return
	}
	s.cfg.Hub.DisconnectDevice(deviceID)
	if list, err := s.enrichParticipants(meetingID); err == nil {
		s.cfg.Hub.BroadcastHostEvent(meetingID, "participant-list", list)
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "rejected"})
}

func (s *Server) handleRevokeParticipant(w http.ResponseWriter, r *http.Request) {
	meetingID := r.PathValue("id")
	deviceID := r.PathValue("deviceId")
	if err := s.cfg.Auth.RevokeDevice(meetingID, deviceID); err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
		return
	}
	s.cfg.Hub.DisconnectDevice(deviceID)
	if list, err := s.enrichParticipants(meetingID); err == nil {
		s.cfg.Hub.BroadcastHostEvent(meetingID, "participant-list", list)
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "revoked"})
}

func (s *Server) handleEndMeeting(w http.ResponseWriter, r *http.Request) {
	meetingID := r.PathValue("id")
	removed, err := s.cfg.Auth.EndMeeting(meetingID)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
		return
	}
	s.cfg.Hub.DisconnectMeeting(meetingID)
	writeJSON(w, http.StatusOK, map[string]any{
		"status":  "ended",
		"removed": removed,
	})
}

func (s *Server) handleAuthChallenge(w http.ResponseWriter, r *http.Request) {
	var req struct {
		DeviceID string `json:"deviceId"`
	}
	if err := decodeJSON(r, &req); err != nil || req.DeviceID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing deviceId"})
		return
	}
	clientIP := extractClientIP(r, s.cfg.TrustProxy)
	nonce, err := s.cfg.Auth.IssueChallenge(req.DeviceID, clientIP)
	if err != nil {
		status := http.StatusUnauthorized
		if errors.Is(err, auth.ErrIPMismatch) {
			status = http.StatusForbidden
		}
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"nonce": nonce})
}

func (s *Server) handleAuthVerify(w http.ResponseWriter, r *http.Request) {
	var req struct {
		DeviceID  string `json:"deviceId"`
		Nonce     string `json:"nonce"`
		Signature string `json:"signature"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	clientIP := extractClientIP(r, s.cfg.TrustProxy)
	dev, token, err := s.cfg.Auth.VerifyChallenge(req.DeviceID, clientIP, req.Nonce, req.Signature)
	if err != nil {
		status := http.StatusUnauthorized
		if errors.Is(err, auth.ErrRateLimited) {
			status = http.StatusTooManyRequests
		}
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"token":  token,
		"device": dev,
	})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	tok := extractBearer(r)
	if tok != "" {
		if sess, ok := s.cfg.Auth.LogoutWithSession(tok); ok && sess.Role == auth.RoleHost && sess.MeetingID != "" {
			_, _ = s.cfg.Auth.EndMeeting(sess.MeetingID)
			s.cfg.Hub.DisconnectMeetingWithReason(sess.MeetingID, "host-left")
		}
	}
	w.Header().Set("Clear-Site-Data", `"cache", "storage"`)
	writeJSON(w, http.StatusOK, map[string]string{"status": "logged_out"})
}

func (s *Server) handleWS(w http.ResponseWriter, r *http.Request) {
	opts := &websocket.AcceptOptions{
		OriginPatterns: s.wsOriginPatterns(r),
	}
	conn, err := websocket.Accept(w, r, opts)
	if err != nil {
		return
	}
	clientIP := extractClientIP(r, s.cfg.TrustProxy)
	s.cfg.Hub.ServeWS(r.Context(), conn, clientIP)
}

func (s *Server) wsOriginPatterns(r *http.Request) []string {
	var patterns []string
	for _, p := range s.cfg.WSOrigins {
		p = strings.TrimSpace(p)
		if p != "" && !containsString(patterns, p) {
			patterns = append(patterns, p)
		}
	}
	if s.cfg.PublicURL != "" {
		if u, err := url.Parse(s.cfg.PublicURL); err == nil && u.Host != "" {
			if !containsString(patterns, u.Host) {
				patterns = append(patterns, u.Host)
			}
		}
	}
	_, host := extractSchemeHost(r, s.cfg.TrustProxy)
	if host != "" && !containsString(patterns, host) {
		patterns = append(patterns, host)
	}
	return patterns
}

func (s *Server) buildJoinURL(r *http.Request, meetingID, inviteToken string) string {
	base := s.cfg.PublicURL
	if base == "" {
		scheme, host := extractSchemeHost(r, s.cfg.TrustProxy)
		if host != "" {
			base = scheme + "://" + host + s.cfg.BasePath
		} else if s.cfg.NetInfo.PrimaryIPv4 != "" {
			scheme = "https"
			if s.cfg.NoTLS {
				scheme = "http"
			}
			base = buildURL(scheme, s.cfg.NetInfo.PrimaryIPv4, s.cfg.Port) + s.cfg.BasePath
		} else {
			scheme = "https"
			if s.cfg.NoTLS {
				scheme = "http"
			}
			base = buildURL(scheme, "127.0.0.1", s.cfg.Port) + s.cfg.BasePath
		}
	}
	return strings.TrimRight(base, "/") + "/#join=" + meetingID + "&t=" + inviteToken
}

func (s *Server) handleStatic(w http.ResponseWriter, r *http.Request) {
	clean := path.Clean("/" + r.URL.Path)
	clean = strings.TrimPrefix(clean, "/")
	if clean == "" {
		clean = "index.html"
	}
	if _, err := fs.Stat(s.web, clean); err != nil {
		clean = "index.html"
	}
	data, err := fs.ReadFile(s.web, clean)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	switch path.Ext(clean) {
	case ".html":
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
	case ".js", ".mjs":
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	case ".css":
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
	case ".svg":
		w.Header().Set("Content-Type", "image/svg+xml")
	case ".json", ".webmanifest":
		w.Header().Set("Content-Type", "application/manifest+json")
	case ".png":
		w.Header().Set("Content-Type", "image/png")
	}
	_, _ = w.Write(data)
}

type enrichedParticipant struct {
	auth.PublicDevice
	Online bool `json:"online"`
}

func (s *Server) enrichParticipants(meetingID string) ([]enrichedParticipant, error) {
	list, err := s.cfg.Auth.ListMeetingDevices(meetingID)
	if err != nil {
		return nil, err
	}
	online := s.cfg.Hub.OnlineDeviceIDsForMeeting(meetingID)
	out := make([]enrichedParticipant, 0, len(list))
	for _, d := range list {
		out = append(out, enrichedParticipant{
			PublicDevice: d,
			Online:       online[d.ID],
		})
	}
	return out, nil
}

func decodeJSON(r *http.Request, out any) error {
	defer r.Body.Close()
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 64*1024))
	dec.DisallowUnknownFields()
	return dec.Decode(out)
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func buildURL(scheme, host string, port int) string {
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		host = "[" + host + "]"
	}
	return scheme + "://" + host + ":" + itoa(port)
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}

func containsString(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}
