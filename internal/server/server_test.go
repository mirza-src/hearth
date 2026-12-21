package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/mirza-src/lanlens/internal/auth"
	"github.com/mirza-src/lanlens/internal/certs"
	"github.com/mirza-src/lanlens/internal/netinfo"
	"github.com/mirza-src/lanlens/internal/signaling"
)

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

	// TLS 1.2 client must be rejected.
	c12 := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs:    pool,
				MaxVersion: tls.VersionTLS12,
			},
		},
	}
	if _, err := c12.Get(ts.URL + "/api/health"); err == nil {
		t.Fatal("expected TLS 1.2 connection to be rejected")
	}

	// TLS 1.3 client succeeds with strict CSP and no-store headers.
	c13 := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs:    pool,
				MinVersion: tls.VersionTLS13,
			},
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
	if got := resp.Header.Get("Cache-Control"); !strings.Contains(got, "no-store") {
		t.Fatalf("missing no-store Cache-Control header: %q", got)
	}
	if resp.Header.Get("X-Frame-Options") != "DENY" {
		t.Fatal("missing X-Frame-Options: DENY")
	}
}

func TestHostAdminAuthAndWSRejection(t *testing.T) {
	ts, mgr, bundle := newTestServer(t)

	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(bundle.CAPEM)
	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13},
		},
	}

	// Missing token -> 403.
	resp, err := client.Get(ts.URL + "/api/host/devices")
	if err != nil {
		t.Fatalf("GET /api/host/devices: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 without host token, got %d", resp.StatusCode)
	}

	// Valid host token from loopback -> 200.
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/host/devices", nil)
	req.Header.Set("X-Host-Token", mgr.HostToken())
	resp2, err := client.Do(req)
	if err != nil {
		t.Fatalf("authed GET /api/host/devices: %v", err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 with valid host token, got %d", resp2.StatusCode)
	}

	// CA cert and Apple mobileconfig endpoints work.
	for _, p := range []string{"/ca.crt", "/lanlens-ca.mobileconfig"} {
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
	conn, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPClient: client,
	})
	if err != nil {
		t.Fatalf("WS dial: %v", err)
	}
	_ = conn.Write(ctx, websocket.MessageText, []byte(`{"type":"auth","token":"invalid"}`))
	if _, _, err := conn.Read(ctx); err == nil {
		t.Fatal("expected WS connection to close on invalid token")
	}
}
