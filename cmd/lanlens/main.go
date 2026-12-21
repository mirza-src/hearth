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
	"syscall"
	"time"

	"github.com/mirza-src/lanlens/internal/auth"
	"github.com/mirza-src/lanlens/internal/certs"
	"github.com/mirza-src/lanlens/internal/netinfo"
	"github.com/mirza-src/lanlens/internal/server"
	"github.com/mirza-src/lanlens/internal/signaling"
)

func main() {
	var (
		bind        = flag.String("bind", "0.0.0.0", "IP address to bind HTTPS/WSS server")
		port        = flag.Int("port", 8443, "TCP port for HTTPS/WSS server")
		tlsDir      = flag.String("tls-dir", defaultTLSDir(), "directory storing ONLY local Root CA & leaf cert")
		ephemeral   = flag.Bool("ephemeral-tls", false, "keep local TLS Root CA & leaf cert strictly in RAM (zero disk writes)")
		advertiseIP = flag.String("advertise-ip", "", "override advertised LAN IP address")
		strictE2EE  = flag.Bool("strict-e2ee", true, "require AES-256-GCM frame-level E2EE on all media tracks")
		openTV      = flag.Bool("open-tv", false, "launch Chromium in GPU-accelerated HDMI kiosk mode on startup")
	)
	flag.Parse()

	info := netinfo.DetectLAN(*advertiseIP)
	bundle, err := certs.EnsureCerts(certs.Config{
		Dir:       *tlsDir,
		Ephemeral: *ephemeral,
		Hostname:  info.Hostname,
		IPs:       info.IPs,
	})
	if err != nil {
		log.Fatalf("tls setup failed: %v", err)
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
	tlsLn := tls.NewListener(ln, bundle.TLSConfig())

	srv, err := server.New(server.Config{
		Port:       actualPort,
		StrictE2EE: *strictE2EE,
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

	hostURL := fmt.Sprintf("https://127.0.0.1:%d/#host=%s", actualPort, authMgr.HostToken())
	lanDisplay := fmt.Sprintf("https://127.0.0.1:%d", actualPort)
	if info.PrimaryIPv4 != "" {
		lanDisplay = fmt.Sprintf("https://%s:%d", info.PrimaryIPv4, actualPort)
	}

	fmt.Println("============================================================")
	fmt.Println("  LanLens — Zero-Cloud, Zero-Storage E2EE LAN Video & Wall")
	fmt.Println("============================================================")
	fmt.Printf("  Host TV / Admin : %s\n", hostURL)
	fmt.Printf("  LAN Device URL  : %s\n", lanDisplay)
	fmt.Printf("  mDNS URL        : https://%s:%d\n", info.MDNSHost, actualPort)
	fmt.Printf("  CA Fingerprint  : %s\n", bundle.Fingerprint)
	fmt.Printf("  TLS Mode        : TLS 1.3 Only (ephemeral=%v)\n", bundle.Ephemeral)
	fmt.Printf("  Privacy         : Storage=NONE (RAM-only) | External=NONE\n")
	fmt.Printf("  Media Security  : DTLS-SRTP + ECDH P-384 + AES-256-GCM E2EE (strict=%v)\n", *strictE2EE)
	fmt.Println("============================================================")

	if *openTV {
		go launchTVKiosk(hostURL)
	}

	errCh := make(chan error, 1)
	go func() {
		if err := httpServer.Serve(tlsLn); err != nil && err != http.ErrServerClosed {
			errCh <- err
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	select {
	case sig := <-sigCh:
		log.Printf("received %s, shutting down cleanly (RAM state wiped)", sig)
		authMgr.PanicRevokeAll()
		hub.DisconnectAllNonHost()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = httpServer.Shutdown(ctx)
	case err := <-errCh:
		log.Fatalf("server error: %v", err)
	}
}

func defaultTLSDir() string {
	cfg, err := os.UserConfigDir()
	if err != nil {
		return ""
	}
	return filepath.Join(cfg, "lanlens", "tls")
}

func launchTVKiosk(hostURL string) {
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
		"--app=" + hostURL,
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
