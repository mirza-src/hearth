package main

import (
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/mirza-src/hearth/internal/auth"
	"github.com/mirza-src/hearth/internal/certs"
	"github.com/mirza-src/hearth/internal/discovery"
	"github.com/mirza-src/hearth/internal/netinfo"
	"github.com/mirza-src/hearth/internal/server"
	"github.com/mirza-src/hearth/internal/signaling"
)

func main() {
	var (
		bind        = flag.String("bind", "0.0.0.0", "IP address to bind server")
		port        = flag.Int("port", 8443, "TCP port for HTTP(S)/WS(S) server")
		tlsDir      = flag.String("tls-dir", defaultTLSDir(), "directory storing ONLY local Root CA & leaf cert")
		ephemeral   = flag.Bool("ephemeral-tls", false, "keep local TLS Root CA & leaf cert strictly in RAM (zero disk writes)")
		noTLS       = flag.Bool("no-tls", false, "disable TLS (for running behind a TLS-terminating reverse proxy)")
		tlsCert     = flag.String("tls-cert", "", "path to custom TLS certificate PEM (disables local CA)")
		tlsKey      = flag.String("tls-key", "", "path to custom TLS private key PEM (disables local CA)")
		trustProxy  = flag.String("trust-proxy", "", "comma-separated proxy IPs/CIDRs trusted for X-Forwarded-* headers")
		publicURL   = flag.String("public-url", "", "public base URL advertised in config and invite links")
		basePath    = flag.String("base-path", "", "URL prefix to strip before routing (e.g. /hearth)")
		wsURL       = flag.String("ws-url", "", "explicit WebSocket URL advertised in GET api/config")
		wsBind      = flag.String("ws-bind", "", "IP address to bind separate WebSocket listener (defaults to --bind)")
		wsPort      = flag.Int("ws-port", 0, "optional separate TCP port dedicated to WebSocket signaling")
		wsOrigins   = flag.String("ws-origins", "", "comma-separated allowed Origin patterns for WebSocket upgrades")
		iceServers  = flag.String("ice-servers", "", "comma-separated optional STUN/TURN URLs advertised in api/config")
		advertiseIP = flag.String("advertise-ip", "", "override advertised LAN IP address")
		strictE2EE  = flag.Bool("strict-e2ee", true, "require AES-256-GCM frame-level E2EE on all media tracks")
		openTV      = flag.Bool("open-tv", false, "launch Chromium in GPU-accelerated kiosk mode on startup")
	)
	flag.Parse()

	if (*tlsCert != "") != (*tlsKey != "") {
		log.Fatalf("both --tls-cert and --tls-key must be specified together")
	}

	trustedCIDRs, err := server.ParseTrustProxyCIDRs(*trustProxy)
	if err != nil {
		log.Fatalf("invalid --trust-proxy: %v", err)
	}

	info := netinfo.DetectLAN(*advertiseIP)
	var bundle *certs.Bundle
	var tlsCfg *tls.Config
	tlsMode := "disabled (--no-tls)"
	caFingerprint := ""

	switch {
	case *noTLS:
		tlsCfg = nil
	case *tlsCert != "" && *tlsKey != "":
		customCert, err := tls.LoadX509KeyPair(*tlsCert, *tlsKey)
		if err != nil {
			log.Fatalf("load custom TLS cert/key failed: %v", err)
		}
		tlsCfg = &tls.Config{
			MinVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{customCert},
			NextProtos:   []string{"h2", "http/1.1"},
		}
		tlsMode = "TLS 1.3 Only (custom cert)"
	default:
		bundle, err = certs.EnsureCerts(certs.Config{
			Dir:       *tlsDir,
			Ephemeral: *ephemeral,
			Hostname:  info.Hostname,
			IPs:       info.IPs,
		})
		if err != nil {
			log.Fatalf("tls setup failed: %v", err)
		}
		tlsCfg = bundle.TLSConfig()
		caFingerprint = bundle.Fingerprint
		tlsMode = fmt.Sprintf("TLS 1.3 Only (ephemeral=%v)", bundle.Ephemeral)
	}

	authMgr, err := auth.NewManager()
	if err != nil {
		log.Fatalf("auth setup failed: %v", err)
	}
	hub := signaling.NewHub(authMgr, *strictE2EE)

	addr := net.JoinHostPort(*bind, strconv.Itoa(*port))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		log.Fatalf("listen %s failed: %v", addr, err)
	}
	actualPort := ln.Addr().(*net.TCPAddr).Port
	if tlsCfg != nil {
		ln = tls.NewListener(ln, tlsCfg)
	}

	normBasePath := server.NormalizeBasePath(*basePath)
	srv, err := server.New(server.Config{
		Port:       actualPort,
		StrictE2EE: *strictE2EE,
		NoTLS:      *noTLS,
		PublicURL:  *publicURL,
		BasePath:   normBasePath,
		WSURL:      *wsURL,
		WSOrigins:  splitCSV(*wsOrigins),
		TrustProxy: trustedCIDRs,
		ICEServers: splitCSV(*iceServers),
		Auth:       authMgr,
		Hub:        hub,
		Certs:      bundle,
		NetInfo:    info,
		StartedAt:  time.Now().UTC(),
	})
	if err != nil {
		log.Fatalf("server init failed: %v", err)
	}

	httpServer := &http.Server{
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	var wsServer *http.Server
	var wsLn net.Listener
	if *wsPort > 0 {
		wsBindAddr := strings.TrimSpace(*wsBind)
		if wsBindAddr == "" {
			wsBindAddr = *bind
		}
		wsAddr := net.JoinHostPort(wsBindAddr, strconv.Itoa(*wsPort))
		wsLn, err = net.Listen("tcp", wsAddr)
		if err != nil {
			log.Fatalf("ws listen %s failed: %v", wsAddr, err)
		}
		if tlsCfg != nil {
			wsLn = tls.NewListener(wsLn, tlsCfg)
		}
		wsServer = &http.Server{
			Handler:           srv.WebSocketHandler(),
			ReadHeaderTimeout: 10 * time.Second,
			IdleTimeout:       60 * time.Second,
		}
	}

	scheme := "https"
	wsScheme := "wss"
	if *noTLS {
		scheme = "http"
		wsScheme = "ws"
	}
	lanDisplay := fmt.Sprintf("%s://127.0.0.1:%d%s", scheme, actualPort, normBasePath)
	if info.PrimaryIPv4 != "" {
		lanDisplay = fmt.Sprintf("%s://%s:%d%s", scheme, info.PrimaryIPv4, actualPort, normBasePath)
	}
	advertiseURL := lanDisplay
	if strings.TrimSpace(*publicURL) != "" {
		advertiseURL = strings.TrimRight(strings.TrimSpace(*publicURL), "/")
	}
	advertiseWSURL := strings.TrimSpace(*wsURL)
	if advertiseWSURL == "" {
		if strings.TrimSpace(*publicURL) != "" {
			switch {
			case strings.HasPrefix(advertiseURL, "https://"):
				advertiseWSURL = "wss://" + strings.TrimPrefix(advertiseURL, "https://") + "/ws"
			case strings.HasPrefix(advertiseURL, "http://"):
				advertiseWSURL = "ws://" + strings.TrimPrefix(advertiseURL, "http://") + "/ws"
			default:
				advertiseWSURL = advertiseURL + "/ws"
			}
		} else {
			hostPort := fmt.Sprintf("127.0.0.1:%d", actualPort)
			if info.PrimaryIPv4 != "" {
				hostPort = fmt.Sprintf("%s:%d", info.PrimaryIPv4, actualPort)
			}
			advertiseWSURL = fmt.Sprintf("%s://%s%s/ws", wsScheme, hostPort, normBasePath)
		}
	}

	discCtx, cancelDisc := context.WithCancel(context.Background())
	broadcaster := discovery.NewBroadcaster(discovery.Config{
		MeetingsFn: authMgr.ListMeetings,
		BaseURL:    advertiseURL,
		WSURL:      advertiseWSURL,
		CertSHA256: caFingerprint,
	})
	go broadcaster.Start(discCtx)

	fmt.Println("============================================================")
	fmt.Println("  Hearth — Zero-Cloud, Zero-Storage E2EE LAN Video Meetings")
	fmt.Println("============================================================")
	fmt.Printf("  LAN URL         : %s\n", lanDisplay)
	if *publicURL != "" {
		fmt.Printf("  Public URL      : %s\n", advertiseURL)
	}
	fmt.Printf("  WebSocket URL   : %s\n", advertiseWSURL)
	if wsLn != nil {
		fmt.Printf("  WS Listener     : %s\n", wsLn.Addr().String())
	}
	fmt.Printf("  mDNS URL        : %s://%s:%d%s\n", scheme, info.MDNSHost, actualPort, normBasePath)
	if caFingerprint != "" {
		fmt.Printf("  CA Fingerprint  : %s\n", caFingerprint)
	}
	fmt.Printf("  TLS Mode        : %s\n", tlsMode)
	fmt.Printf("  Privacy         : Storage=NONE (RAM-only) | External=NONE\n")
	fmt.Printf("  Media Security  : DTLS-SRTP + ECDH P-384 + AES-256-GCM E2EE (strict=%v)\n", *strictE2EE)
	fmt.Println("============================================================")

	if *openTV {
		go launchTVKiosk(lanDisplay)
	}

	errCh := make(chan error, 2)
	go func() {
		if err := httpServer.Serve(ln); err != nil && err != http.ErrServerClosed {
			errCh <- err
		}
	}()
	if wsServer != nil && wsLn != nil {
		go func() {
			if err := wsServer.Serve(wsLn); err != nil && err != http.ErrServerClosed {
				errCh <- err
			}
		}()
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	select {
	case sig := <-sigCh:
		log.Printf("received %s, shutting down cleanly (RAM state wiped)", sig)
		cancelDisc()
		authMgr.PanicRevokeAll()
		hub.DisconnectAllNonHost()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = httpServer.Shutdown(ctx)
		if wsServer != nil {
			_ = wsServer.Shutdown(ctx)
		}
	case err := <-errCh:
		cancelDisc()
		log.Fatalf("server error: %v", err)
	}
}

func splitCSV(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		p := strings.TrimSpace(part)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func defaultTLSDir() string {
	cfg, err := os.UserConfigDir()
	if err != nil {
		return ""
	}
	return filepath.Join(cfg, "hearth", "tls")
}

func launchTVKiosk(appURL string) {
	time.Sleep(400 * time.Millisecond)
	candidates := []string{"chromium", "google-chrome", "brave"}
	var bin string
	for _, c := range candidates {
		if p, err := exec.LookPath(c); err == nil {
			bin = p
			break
		}
	}
	if bin == "" {
		log.Printf("warning: --open-tv could not find chromium/google-chrome/brave in PATH")
		return
	}
	args := []string{
		"--kiosk",
		"--app=" + appURL,
		"--autoplay-policy=no-user-gesture-required",
		"--ignore-gpu-blocklist",
		"--enable-zero-copy",
		"--enable-features=VaapiVideoDecodeLinuxGL,AcceleratedVideoDecodeLinuxGL",
		"--disable-features=MediaRouter",
		"--disable-background-networking",
		"--webrtc-ip-handling-policy=default_public_and_private_interfaces",
		"--no-first-run",
	}
	cmd := exec.Command(bin, args...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		log.Printf("warning: failed to launch TV kiosk: %v", err)
	}
}
