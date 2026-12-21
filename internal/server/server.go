package server

import (
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"path"
	"strings"
	"time"

	"github.com/coder/websocket"
	"github.com/mirza-src/lanlens/internal/auth"
	"github.com/mirza-src/lanlens/internal/certs"
	"github.com/mirza-src/lanlens/internal/netinfo"
	"github.com/mirza-src/lanlens/internal/signaling"
)

// Config configures the LanLens HTTPS/WSS server.
type Config struct {
	Port       int
	StrictE2EE bool
	Auth       *auth.Manager
	Hub        *signaling.Hub
	Certs      *certs.Bundle
	NetInfo    netinfo.Info
	StartedAt  time.Time
}

// Server serves the embedded PWA, zero-trust pairing/auth API, loopback host admin API,
// and RAM-only WebSocket signaling hub strictly over TLS 1.3.
type Server struct {
	cfg     Config
	mux     *http.ServeMux
	handler http.Handler
	web     fs.FS
}

// New constructs a configured LanLens HTTP server handler.
func New(cfg Config) (*Server, error) {
	if cfg.StartedAt.IsZero() {
		cfg.StartedAt = time.Now().UTC()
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
	s.handler = securityHeaders(s.mux)
	return s, nil
}

// Handler returns the root http.Handler with strict security headers applied.
func (s *Server) Handler() http.Handler {
	return s.handler
}

func (s *Server) routes() {
	// Public minimal endpoints (zero sensitive data exposed).
	s.mux.HandleFunc("GET /api/health", s.handleHealth)
	s.mux.HandleFunc("GET /ca.crt", s.handleCACert)
	s.mux.HandleFunc("GET /lanlens-ca.mobileconfig", s.handleAppleProfile)
	s.mux.HandleFunc("POST /api/pair/request", s.handlePairRequest)
	s.mux.HandleFunc("GET /api/pair/status", s.handlePairStatus)
	s.mux.HandleFunc("POST /api/auth/challenge", s.handleAuthChallenge)
	s.mux.HandleFunc("POST /api/auth/verify", s.handleAuthVerify)

	// Authenticated device endpoints.
	s.mux.HandleFunc("GET /ws", s.handleWS)
	s.mux.HandleFunc("POST /api/auth/logout", s.handleLogout)

	// Loopback-only Host PC admin endpoints.
	s.mux.HandleFunc("GET /api/host/info", s.requireHostLoopback(s.handleHostInfo))
	s.mux.HandleFunc("POST /api/host/session", s.requireHostLoopback(s.handleHostSession))
	s.mux.HandleFunc("POST /api/host/invites", s.requireHostLoopback(s.handleHostCreateInvite))
	s.mux.HandleFunc("GET /api/host/devices", s.requireHostLoopback(s.handleHostListDevices))
	s.mux.HandleFunc("POST /api/host/devices/{id}/approve", s.requireHostLoopback(s.handleHostApprove))
	s.mux.HandleFunc("POST /api/host/devices/{id}/reject", s.requireHostLoopback(s.handleHostReject))
	s.mux.HandleFunc("POST /api/host/devices/{id}/revoke", s.requireHostLoopback(s.handleHostRevoke))
	s.mux.HandleFunc("POST /api/host/panic", s.requireHostLoopback(s.handleHostPanic))

	// Static embedded PWA fallback.
	s.mux.HandleFunc("GET /", s.handleStatic)
}

func (s *Server) requireHostLoopback(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !isLoopbackAddr(r.RemoteAddr) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "host admin is loopback-only"})
			return
		}
		tok := r.Header.Get("X-Host-Token")
		if !s.cfg.Auth.ValidateHostToken(tok) {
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

func (s *Server) handleCACert(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/x-x509-ca-cert")
	w.Header().Set("Content-Disposition", `attachment; filename="lanlens-root-ca.crt"`)
	_, _ = w.Write(s.cfg.Certs.CAPEM)
}

func (s *Server) handleAppleProfile(w http.ResponseWriter, _ *http.Request) {
	profile := certs.AppleMobileConfig(s.cfg.Certs.CAPEM)
	w.Header().Set("Content-Type", "application/x-apple-aspen-config")
	w.Header().Set("Content-Disposition", `attachment; filename="lanlens-ca.mobileconfig"`)
	_, _ = w.Write(profile)
}

func (s *Server) handlePairRequest(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Code      string               `json:"code"`
		Name      string               `json:"name"`
		PublicKey auth.RawECDSAP256JWK `json:"publicKey"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	dev, err := s.cfg.Auth.RequestPair(req.Code, req.Name, r.RemoteAddr, req.PublicKey)
	if err != nil {
		status := http.StatusUnauthorized
		switch {
		case errors.Is(err, auth.ErrRateLimited):
			status = http.StatusTooManyRequests
		case errors.Is(err, auth.ErrInvalidPublicKey):
			status = http.StatusBadRequest
		}
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}
	if dev.Status == auth.StatusPending {
		s.cfg.Hub.BroadcastHostEvent("pair-pending", dev)
	} else {
		s.cfg.Hub.BroadcastHostEvent("device-list", s.enrichDevices())
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"device": dev,
	})
}

func (s *Server) handlePairStatus(w http.ResponseWriter, r *http.Request) {
	deviceID := strings.TrimSpace(r.URL.Query().Get("deviceId"))
	if deviceID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing deviceId"})
		return
	}
	status, role, err := s.cfg.Auth.DeviceStatusForIP(deviceID, r.RemoteAddr)
	if err != nil {
		if errors.Is(err, auth.ErrIPMismatch) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
			return
		}
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status": status,
		"role":   role,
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
	nonce, err := s.cfg.Auth.IssueChallenge(req.DeviceID, r.RemoteAddr)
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
	dev, token, err := s.cfg.Auth.VerifyChallenge(req.DeviceID, r.RemoteAddr, req.Nonce, req.Signature)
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
		s.cfg.Auth.Logout(tok)
	}
	w.Header().Set("Clear-Site-Data", `"cache", "storage"`)
	writeJSON(w, http.StatusOK, map[string]string{"status": "logged_out"})
}

func (s *Server) handleWS(w http.ResponseWriter, r *http.Request) {
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		// Same-origin enforcement protects against CSWSH from other browser tabs.
		InsecureSkipVerify: false,
	})
	if err != nil {
		return
	}
	s.cfg.Hub.ServeWS(r.Context(), conn, r.RemoteAddr)
}

func (s *Server) handleHostInfo(w http.ResponseWriter, _ *http.Request) {
	lanURLs := make([]string, 0, len(s.cfg.NetInfo.IPs)+1)
	if s.cfg.NetInfo.PrimaryIPv4 != "" {
		lanURLs = append(lanURLs, buildHTTPSURL(s.cfg.NetInfo.PrimaryIPv4, s.cfg.Port))
	}
	for _, ip := range s.cfg.NetInfo.IPs {
		if ip4 := ip.To4(); ip4 != nil {
			u := buildHTTPSURL(ip4.String(), s.cfg.Port)
			if !containsString(lanURLs, u) {
				lanURLs = append(lanURLs, u)
			}
		}
	}
	mdnsURL := buildHTTPSURL(s.cfg.NetInfo.MDNSHost, s.cfg.Port)
	writeJSON(w, http.StatusOK, map[string]any{
		"hostname":      s.cfg.NetInfo.Hostname,
		"mdnsUrl":       mdnsURL,
		"primaryLanUrl": firstOrDefault(lanURLs, mdnsURL),
		"lanUrls":       lanURLs,
		"port":          s.cfg.Port,
		"caFingerprint": s.cfg.Certs.Fingerprint,
		"ephemeralTls":  s.cfg.Certs.Ephemeral,
		"strictE2EE":    s.cfg.StrictE2EE,
		"uptimeSeconds": int(time.Since(s.cfg.StartedAt).Seconds()),
	})
}

func (s *Server) handleHostSession(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name      string               `json:"name"`
		PublicKey auth.RawECDSAP256JWK `json:"publicKey"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	dev, token, err := s.cfg.Auth.CreateHostSession(r.RemoteAddr, req.Name, req.PublicKey)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"token":  token,
		"device": dev,
	})
}

func (s *Server) handleHostCreateInvite(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Role        auth.Role `json:"role"`
		AutoApprove bool      `json:"autoApprove"`
		TTLSeconds  int       `json:"ttlSeconds"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	ttl := auth.DefaultInviteTTL
	if req.TTLSeconds >= 15 && req.TTLSeconds <= 300 {
		ttl = time.Duration(req.TTLSeconds) * time.Second
	}
	inv, err := s.cfg.Auth.CreateInvite(req.Role, req.AutoApprove, ttl)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	baseURL := buildHTTPSURL(s.cfg.NetInfo.PrimaryIPv4, s.cfg.Port)
	if s.cfg.NetInfo.PrimaryIPv4 == "" {
		baseURL = buildHTTPSURL("127.0.0.1", s.cfg.Port)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"invite": inv,
		"qrUrl":  baseURL + "/#pair=" + inv.QRToken,
	})
}

func (s *Server) handleHostListDevices(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"devices": s.enrichDevices(),
	})
}

func (s *Server) handleHostApprove(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	dev, err := s.cfg.Auth.ApproveDevice(id)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
		return
	}
	s.cfg.Hub.BroadcastHostEvent("device-list", s.enrichDevices())
	writeJSON(w, http.StatusOK, map[string]any{"device": dev})
}

func (s *Server) handleHostReject(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.cfg.Auth.RejectDevice(id); err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
		return
	}
	s.cfg.Hub.DisconnectDevice(id)
	s.cfg.Hub.BroadcastHostEvent("device-list", s.enrichDevices())
	writeJSON(w, http.StatusOK, map[string]string{"status": "rejected"})
}

func (s *Server) handleHostRevoke(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.cfg.Auth.RevokeDevice(id); err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
		return
	}
	s.cfg.Hub.DisconnectDevice(id)
	s.cfg.Hub.BroadcastHostEvent("device-list", s.enrichDevices())
	writeJSON(w, http.StatusOK, map[string]string{"status": "revoked"})
}

func (s *Server) handleHostPanic(w http.ResponseWriter, _ *http.Request) {
	removed := s.cfg.Auth.PanicRevokeAll()
	s.cfg.Hub.DisconnectAllNonHost()
	s.cfg.Hub.BroadcastHostEvent("device-list", s.enrichDevices())
	writeJSON(w, http.StatusOK, map[string]any{
		"status":  "panic_complete",
		"removed": removed,
	})
}

func (s *Server) handleStatic(w http.ResponseWriter, r *http.Request) {
	clean := path.Clean("/" + r.URL.Path)
	clean = strings.TrimPrefix(clean, "/")
	if clean == "" {
		clean = "index.html"
	}
	if _, err := fs.Stat(s.web, clean); err != nil {
		// SPA fallback to index.html if present.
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

type enrichedDevice struct {
	auth.PublicDevice
	Online bool `json:"online"`
}

func (s *Server) enrichDevices() []enrichedDevice {
	list := s.cfg.Auth.ListDevices()
	online := s.cfg.Hub.OnlineDeviceIDs()
	out := make([]enrichedDevice, 0, len(list))
	for _, d := range list {
		out = append(out, enrichedDevice{
			PublicDevice: d,
			Online:       online[d.ID],
		})
	}
	return out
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

func buildHTTPSURL(host string, port int) string {
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		host = "[" + host + "]"
	}
	return "https://" + host + ":" + itoa(port)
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

func firstOrDefault(list []string, fallback string) string {
	if len(list) > 0 {
		return list[0]
	}
	return fallback
}
