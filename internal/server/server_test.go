package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/mirza-src/hearth/internal/auth"
	"github.com/mirza-src/hearth/internal/certs"
	"github.com/mirza-src/hearth/internal/netinfo"
	"github.com/mirza-src/hearth/internal/signaling"
)

func testJWK(t *testing.T) auth.RawECDSAP256JWK {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	xb := make([]byte, 32)
	yb := make([]byte, 32)
	priv.PublicKey.X.FillBytes(xb)
	priv.PublicKey.Y.FillBytes(yb)
	return auth.RawECDSAP256JWK{
		Kty: "EC", Crv: "P-256",
		X: base64.RawURLEncoding.EncodeToString(xb),
		Y: base64.RawURLEncoding.EncodeToString(yb),
	}
}

func newTestServer(t *testing.T) (*httptest.Server, *auth.Manager, *certs.Bundle) {
	t.Helper()
	mgr, err := auth.NewManager()
	if err != nil {
		t.Fatalf("auth.NewManager: %v", err)
	}
	bundle, err := certs.EnsureCerts(certs.Config{Ephemeral: true, Hostname: "localhost"})
	if err != nil {
		t.Fatalf("EnsureCerts: %v", err)
	}
	hub := signaling.NewHub(mgr, true)
	srv, err := New(Config{
		Port:       8443,
		StrictE2EE: true,
		Auth:       mgr,
		Hub:        hub,
		Certs:      bundle,
		NetInfo:    netinfo.Info{Hostname: "localhost", MDNSHost: "localhost.local", PrimaryIPv4: "127.0.0.1"},
	})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	ts := httptest.NewUnstartedServer(srv.Handler())
	ts.TLS = bundle.TLSConfig()
	ts.StartTLS()
	t.Cleanup(ts.Close)
	return ts, mgr, bundle
}

func TestTLS13OnlyAndSecurityHeaders(t *testing.T) {
	ts, _, bundle := newTestServer(t)

	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(bundle.CAPEM)

	c12 := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: pool, MaxVersion: tls.VersionTLS12},
		},
	}
	if _, err := c12.Get(ts.URL + "/api/health"); err == nil {
		t.Fatal("expected TLS 1.2 connection to be rejected")
	}

	c13 := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13},
		},
	}
	resp, err := c13.Get(ts.URL + "/api/health")
	if err != nil {
		t.Fatalf("TLS 1.3 GET /api/health: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	if got := resp.Header.Get("Content-Security-Policy"); !strings.Contains(got, "default-src 'self'") {
		t.Fatalf("missing strict CSP header: %q", got)
	}
	if got := resp.Header.Get("Strict-Transport-Security"); got == "" {
		t.Fatal("expected HSTS header on TLS response")
	}
	if got := resp.Header.Get("Cache-Control"); !strings.Contains(got, "no-store") {
		t.Fatalf("missing no-store Cache-Control header: %q", got)
	}
}

func TestMeetingEndpointsAndWSRejection(t *testing.T) {
	ts, _, bundle := newTestServer(t)
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(bundle.CAPEM)
	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13},
		},
	}

	// Create meeting.
	body, _ := json.Marshal(map[string]any{
		"title":      "Family Call",
		"hostName":   "Mirza",
		"accessMode": "approval",
		"publicKey":  testJWK(t),
	})
	resp, err := client.Post(ts.URL+"/api/meetings", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("POST /api/meetings: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	var created struct {
		Meeting     auth.MeetingSummary `json:"meeting"`
		HostToken   string              `json:"hostToken"`
		InviteToken string              `json:"inviteToken"`
		JoinURL     string              `json:"joinUrl"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&created); err != nil {
		t.Fatalf("decode create response: %v", err)
	}
	if !strings.Contains(created.JoinURL, "/#join="+created.Meeting.ID+"&t="+created.InviteToken) {
		t.Fatalf("unexpected joinUrl: %s", created.JoinURL)
	}

	// Host endpoint without token -> 403.
	r403, err := client.Get(ts.URL + "/api/meetings/" + created.Meeting.ID + "/participants")
	if err != nil {
		t.Fatalf("GET participants: %v", err)
	}
	r403.Body.Close()
	if r403.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 without X-Host-Token, got %d", r403.StatusCode)
	}

	// Host endpoint with valid token -> 200.
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/meetings/"+created.Meeting.ID+"/participants", nil)
	req.Header.Set("X-Host-Token", created.HostToken)
	r200, err := client.Do(req)
	if err != nil {
		t.Fatalf("authed GET participants: %v", err)
	}
	r200.Body.Close()
	if r200.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 with valid X-Host-Token, got %d", r200.StatusCode)
	}

	// Member joins approval meeting -> pending.
	joinBody, _ := json.Marshal(map[string]any{
		"name":        "Guest",
		"inviteToken": created.InviteToken,
		"publicKey":   testJWK(t),
	})
	jr, err := client.Post(ts.URL+"/api/meetings/"+created.Meeting.ID+"/join", "application/json", bytes.NewReader(joinBody))
	if err != nil {
		t.Fatalf("POST join: %v", err)
	}
	var joined struct {
		Device     auth.PublicDevice `json:"device"`
		AccessMode string            `json:"accessMode"`
	}
	_ = json.NewDecoder(jr.Body).Decode(&joined)
	jr.Body.Close()
	if joined.Device.Status != auth.StatusPending || joined.AccessMode != "approval" {
		t.Fatalf("expected pending approval join, got %+v", joined)
	}

	// Approve participant.
	appReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/meetings/"+created.Meeting.ID+"/participants/"+joined.Device.ID+"/approve", nil)
	appReq.Header.Set("X-Host-Token", created.HostToken)
	ar, err := client.Do(appReq)
	if err != nil {
		t.Fatalf("POST approve: %v", err)
	}
	ar.Body.Close()
	if ar.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 approve, got %d", ar.StatusCode)
	}

	// CA endpoints return 200 with local CA.
	for _, p := range []string{"/ca.crt", "/hearth-ca.mobileconfig"} {
		r, err := client.Get(ts.URL + p)
		if err != nil {
			t.Fatalf("GET %s: %v", p, err)
		}
		r.Body.Close()
		if r.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 for %s, got %d", p, r.StatusCode)
		}
	}

	// WebSocket rejects invalid token.
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	wsURL := "wss" + strings.TrimPrefix(ts.URL, "https") + "/ws"
	conn, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{HTTPClient: client})
	if err != nil {
		t.Fatalf("WS dial: %v", err)
	}
	_ = conn.Write(ctx, websocket.MessageText, []byte(`{"type":"auth","token":"invalid"}`))
	if _, _, err := conn.Read(ctx); err == nil {
		t.Fatal("expected WS connection to close on invalid token")
	}
}

func TestReverseProxyBasePathNoTLSAndSeparateWS(t *testing.T) {
	mgr, err := auth.NewManager()
	if err != nil {
		t.Fatalf("auth.NewManager: %v", err)
	}
	trusted, err := ParseTrustProxyCIDRs("127.0.0.1/32")
	if err != nil {
		t.Fatalf("ParseTrustProxyCIDRs: %v", err)
	}
	hub := signaling.NewHub(mgr, true)
	srv, err := New(Config{
		Port:       8080,
		StrictE2EE: true,
		NoTLS:      true,
		BasePath:   "/hearth/",
		PublicURL:  "https://meet.example.com/hearth",
		WSURL:      "wss://ws.example.com/ws",
		WSOrigins:  []string{"meet.example.com"},
		TrustProxy: trusted,
		ICEServers: []string{"stun:stun.example.com:3478"},
		Auth:       mgr,
		Hub:        hub,
		NetInfo:    netinfo.Info{Hostname: "localhost", PrimaryIPv4: "127.0.0.1"},
	})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}

	// Plain HTTP without X-Forwarded-Proto must omit HSTS and include ws: + WSURL origin in CSP.
	req := httptest.NewRequest(http.MethodGet, "/hearth/api/config", nil)
	req.RemoteAddr = "127.0.0.1:12345"
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 for /hearth/api/config, got %d", rr.Code)
	}
	if rr.Header().Get("Strict-Transport-Security") != "" {
		t.Fatal("must omit HSTS on plain HTTP without X-Forwarded-Proto: https")
	}
	csp := rr.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "ws:") || !strings.Contains(csp, "wss://ws.example.com") {
		t.Fatalf("expected ws: and wsUrl origin in CSP, got %q", csp)
	}
	var cfg map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &cfg); err != nil {
		t.Fatalf("decode config: %v", err)
	}
	if cfg["wsUrl"] != "wss://ws.example.com/ws" || cfg["basePath"] != "/hearth" || cfg["tlsEnabled"] != false {
		t.Fatalf("unexpected /api/config: %+v", cfg)
	}

	// Request outside basePath -> 404.
	req404 := httptest.NewRequest(http.MethodGet, "/api/config", nil)
	rr404 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr404, req404)
	if rr404.Code != http.StatusNotFound {
		t.Fatalf("expected 404 outside basePath, got %d", rr404.Code)
	}

	// When WSURL is empty, api/config leaves wsUrl empty so clients derive it from their own base URL.
	srvNoWS, err := New(Config{
		Port:       8080,
		NoTLS:      true,
		StrictE2EE: true,
		Auth:       mgr,
		Hub:        hub,
		NetInfo:    netinfo.Info{Hostname: "localhost", PrimaryIPv4: "127.0.0.1"},
	})
	if err != nil {
		t.Fatalf("server.New (no wsUrl): %v", err)
	}
	reqNoWS := httptest.NewRequest(http.MethodGet, "/api/config", nil)
	rrNoWS := httptest.NewRecorder()
	srvNoWS.Handler().ServeHTTP(rrNoWS, reqNoWS)
	if rrNoWS.Code != http.StatusOK {
		t.Fatalf("expected 200 for /api/config without wsUrl, got %d", rrNoWS.Code)
	}
	var cfgNoWS map[string]any
	if err := json.Unmarshal(rrNoWS.Body.Bytes(), &cfgNoWS); err != nil {
		t.Fatalf("decode config (no wsUrl): %v", err)
	}
	if cfgNoWS["wsUrl"] != "" {
		t.Fatalf("expected empty wsUrl when unset, got %q", cfgNoWS["wsUrl"])
	}

	// CA cert returns 404 when NoTLS (no local CA).
	reqCA := httptest.NewRequest(http.MethodGet, "/hearth/ca.crt", nil)
	rrCA := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rrCA, reqCA)
	if rrCA.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for /ca.crt with --no-tls, got %d", rrCA.Code)
	}

	// Trusted proxy with X-Forwarded-Proto: https enables HSTS.
	reqHTTPS := httptest.NewRequest(http.MethodGet, "/hearth/api/health", nil)
	reqHTTPS.RemoteAddr = "127.0.0.1:12345"
	reqHTTPS.Header.Set("X-Forwarded-Proto", "https")
	reqHTTPS.Header.Set("X-Forwarded-For", "203.0.113.10, 10.0.0.1")
	rrHTTPS := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rrHTTPS, reqHTTPS)
	if rrHTTPS.Header().Get("Strict-Transport-Security") == "" {
		t.Fatal("expected HSTS when trusted proxy sets X-Forwarded-Proto: https")
	}
	if gotIP := extractClientIP(reqHTTPS, trusted); gotIP != "203.0.113.10" {
		t.Fatalf("expected X-Forwarded-For IP 203.0.113.10, got %s", gotIP)
	}

	// Separate WebSocketHandler works cleanly.
	wsSrv := httptest.NewServer(srv.WebSocketHandler())
	defer wsSrv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	wsURL := "ws" + strings.TrimPrefix(wsSrv.URL, "http")
	conn, _, err := websocket.Dial(ctx, wsURL, nil)
	if err != nil {
		t.Fatalf("dial separate WS handler: %v", err)
	}
	_ = conn.Write(ctx, websocket.MessageText, []byte(`{"type":"auth","token":"bad"}`))
	if _, _, err := conn.Read(ctx); err == nil {
		t.Fatal("expected invalid token on separate WS listener to close")
	}
}

func TestHostLogoutEndsMeeting(t *testing.T) {
	ts, mgr, bundle := newTestServer(t)
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(bundle.CAPEM)
	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13},
		},
	}

	body, _ := json.Marshal(map[string]any{
		"title":      "Logout Test",
		"hostName":   "Mirza",
		"accessMode": "open",
		"publicKey":  testJWK(t),
	})
	resp, err := client.Post(ts.URL+"/api/meetings", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("POST /api/meetings: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	var created struct {
		Meeting auth.MeetingSummary `json:"meeting"`
		Token   string              `json:"token"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&created); err != nil {
		t.Fatalf("decode create response: %v", err)
	}

	// Verify meeting is listed before logout.
	listMeetings := func() []auth.MeetingSummary {
		t.Helper()
		r, err := client.Get(ts.URL + "/api/meetings")
		if err != nil {
			t.Fatalf("GET /api/meetings: %v", err)
		}
		defer r.Body.Close()
		var out struct {
			Meetings []auth.MeetingSummary `json:"meetings"`
		}
		if err := json.NewDecoder(r.Body).Decode(&out); err != nil {
			t.Fatalf("decode meetings: %v", err)
		}
		return out.Meetings
	}
	if got := listMeetings(); len(got) != 1 || got[0].ID != created.Meeting.ID {
		t.Fatalf("expected meeting %s in list, got %+v", created.Meeting.ID, got)
	}

	// Host logs out -> meeting ends and disappears from GET /api/meetings.
	logoutReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/auth/logout", nil)
	logoutReq.Header.Set("Authorization", "Bearer "+created.Token)
	lr, err := client.Do(logoutReq)
	if err != nil {
		t.Fatalf("POST /api/auth/logout: %v", err)
	}
	lr.Body.Close()
	if lr.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 logout, got %d", lr.StatusCode)
	}

	if got := listMeetings(); len(got) != 0 {
		t.Fatalf("expected no meetings after host logout, got %+v", got)
	}
	if _, _, ok := mgr.GetMeeting(created.Meeting.ID); ok {
		t.Fatal("expected meeting to be removed from auth.Manager after host logout")
	}
}
