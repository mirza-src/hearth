package certs

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

const (
	caCommonName     = "LanLens Local Root CA"
	caValidity       = 10 * 365 * 24 * time.Hour
	leafValidity     = 365 * 24 * time.Hour
	leafRenewBefore  = 30 * 24 * time.Hour
	caCertFilename   = "ca.crt"
	caKeyFilename    = "ca.key"
	leafCertFilename = "server.crt"
	leafKeyFilename  = "server.key"
)

// Config controls how local TLS certificates are generated and optionally stored.
type Config struct {
	Dir       string
	Ephemeral bool
	Hostname  string
	IPs       []net.IP
}

// Bundle holds the active local Root CA and TLS 1.3 leaf certificate.
type Bundle struct {
	CACert      *x509.Certificate
	CAPEM       []byte
	CAKey       *ecdsa.PrivateKey
	LeafCert    tls.Certificate
	LeafX509    *x509.Certificate
	Fingerprint string
	Ephemeral   bool
}

// EnsureCerts returns a local Root CA and leaf certificate covering localhost,
// hostname, hostname.local, and all provided LAN IPs.
// When cfg.Ephemeral is true, nothing is written to disk.
func EnsureCerts(cfg Config) (*Bundle, error) {
	dnsNames := buildDNSNames(cfg.Hostname)
	ips := buildIPList(cfg.IPs)

	if cfg.Ephemeral || strings.TrimSpace(cfg.Dir) == "" {
		return generateEphemeral(dnsNames, ips)
	}

	if err := os.MkdirAll(cfg.Dir, 0o700); err != nil {
		return nil, fmt.Errorf("create tls dir: %w", err)
	}
	_ = os.Chmod(cfg.Dir, 0o700)

	caCert, caKey, caPEM, err := loadOrCreateCA(cfg.Dir)
	if err != nil {
		return nil, err
	}

	leafTLSCert, leafX509, err := loadOrCreateLeaf(cfg.Dir, caCert, caKey, dnsNames, ips)
	if err != nil {
		return nil, err
	}

	return &Bundle{
		CACert:      caCert,
		CAPEM:       caPEM,
		CAKey:       caKey,
		LeafCert:    leafTLSCert,
		LeafX509:    leafX509,
		Fingerprint: formatFingerprint(caCert.Raw),
		Ephemeral:   false,
	}, nil
}

// TLSConfig returns a strict TLS 1.3-only configuration using modern ECDHE/PQ curves.
func (b *Bundle) TLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{b.LeafCert},
		CurvePreferences: []tls.CurveID{
			tls.X25519MLKEM768,
			tls.X25519,
			tls.CurveP384,
			tls.CurveP256,
		},
		NextProtos: []string{"h2", "http/1.1"},
	}
}

// AppleMobileConfig builds a valid .mobileconfig profile embedding the Root CA
// certificate for easy trust installation on iOS, iPadOS, and macOS.
func AppleMobileConfig(caPEM []byte) []byte {
	block, _ := pem.Decode(caPEM)
	var der []byte
	if block != nil {
		der = block.Bytes
	} else {
		der = caPEM
	}

	sum := sha256.Sum256(der)
	shortID := strings.ToUpper(hex.EncodeToString(sum[:6]))
	certB64 := wrapBase64(base64.StdEncoding.EncodeToString(der), 64)

	var buf bytes.Buffer
	buf.WriteString(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>PayloadContent</key>
  <array>
    <dict>
      <key>PayloadCertificateFileName</key>
      <string>lanlens-root-ca.cer</string>
      <key>PayloadContent</key>
      <data>
`)
	buf.WriteString(certB64)
	buf.WriteString(`
      </data>
      <key>PayloadDescription</key>
      <string>Adds the local LanLens Root CA certificate for TLS 1.3 LAN connections.</string>
      <key>PayloadDisplayName</key>
      <string>LanLens Local Root CA</string>
      <key>PayloadIdentifier</key>
      <string>local.lanlens.ca.`)
	buf.WriteString(shortID)
	buf.WriteString(`</string>
      <key>PayloadType</key>
      <string>com.apple.security.root</string>
      <key>PayloadUUID</key>
      <string>`)
	buf.WriteString(deterministicUUID(sum[:16], 1))
	buf.WriteString(`</string>
      <key>PayloadVersion</key>
      <integer>1</integer>
    </dict>
  </array>
  <key>PayloadDescription</key>
  <string>Installs the local-only LanLens Root CA for zero-cloud encrypted LAN video calls and camera mirrors.</string>
  <key>PayloadDisplayName</key>
  <string>LanLens Local HTTPS Trust</string>
  <key>PayloadIdentifier</key>
  <string>local.lanlens.profile.`)
	buf.WriteString(shortID)
	buf.WriteString(`</string>
  <key>PayloadRemovalDisallowed</key>
  <false/>
  <key>PayloadType</key>
  <string>Configuration</string>
  <key>PayloadUUID</key>
  <string>`)
	buf.WriteString(deterministicUUID(sum[:16], 2))
	buf.WriteString(`</string>
  <key>PayloadVersion</key>
  <integer>1</integer>
</dict>
</plist>
`)
	return buf.Bytes()
}

func generateEphemeral(dnsNames []string, ips []net.IP) (*Bundle, error) {
	caCert, caKey, caPEM, err := generateCA()
	if err != nil {
		return nil, err
	}
	leafCert, leafKey, leafPEM, leafKeyPEM, err := generateLeaf(caCert, caKey, dnsNames, ips)
	if err != nil {
		return nil, err
	}
	tlsCert, err := tls.X509KeyPair(leafPEM, leafKeyPEM)
	if err != nil {
		return nil, fmt.Errorf("parse ephemeral keypair: %w", err)
	}
	_ = leafKey
	return &Bundle{
		CACert:      caCert,
		CAPEM:       caPEM,
		CAKey:       caKey,
		LeafCert:    tlsCert,
		LeafX509:    leafCert,
		Fingerprint: formatFingerprint(caCert.Raw),
		Ephemeral:   true,
	}, nil
}

func loadOrCreateCA(dir string) (*x509.Certificate, *ecdsa.PrivateKey, []byte, error) {
	certPath := filepath.Join(dir, caCertFilename)
	keyPath := filepath.Join(dir, caKeyFilename)

	caPEM, errC := os.ReadFile(certPath)
	keyPEM, errK := os.ReadFile(keyPath)
	if errC == nil && errK == nil {
		cert, err := parseCertPEM(caPEM)
		key, err2 := parseECKeyPEM(keyPEM)
		if err == nil && err2 == nil && time.Until(cert.NotAfter) > leafRenewBefore {
			return cert, key, caPEM, nil
		}
	}

	cert, key, newCAPEM, err := generateCA()
	if err != nil {
		return nil, nil, nil, err
	}
	keyBytes, err := marshalECKeyPEM(key)
	if err != nil {
		return nil, nil, nil, err
	}
	if err := writeFileStrict(certPath, newCAPEM, 0o644); err != nil {
		return nil, nil, nil, err
	}
	if err := writeFileStrict(keyPath, keyBytes, 0o600); err != nil {
		return nil, nil, nil, err
	}
	return cert, key, newCAPEM, nil
}

func loadOrCreateLeaf(dir string, caCert *x509.Certificate, caKey *ecdsa.PrivateKey, dnsNames []string, ips []net.IP) (tls.Certificate, *x509.Certificate, error) {
	certPath := filepath.Join(dir, leafCertFilename)
	keyPath := filepath.Join(dir, leafKeyFilename)

	leafPEM, errC := os.ReadFile(certPath)
	keyPEM, errK := os.ReadFile(keyPath)
	if errC == nil && errK == nil {
		leafX509, err1 := parseCertPEM(leafPEM)
		tlsCert, err2 := tls.X509KeyPair(leafPEM, keyPEM)
		if err1 == nil && err2 == nil && leafValidFor(leafX509, caCert, dnsNames, ips) {
			return tlsCert, leafX509, nil
		}
	}

	leafX509, _, newLeafPEM, newKeyPEM, err := generateLeaf(caCert, caKey, dnsNames, ips)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	if err := writeFileStrict(certPath, newLeafPEM, 0o644); err != nil {
		return tls.Certificate{}, nil, err
	}
	if err := writeFileStrict(keyPath, newKeyPEM, 0o600); err != nil {
		return tls.Certificate{}, nil, err
	}
	tlsCert, err := tls.X509KeyPair(newLeafPEM, newKeyPEM)
	if err != nil {
		return tls.Certificate{}, nil, fmt.Errorf("parse leaf keypair: %w", err)
	}
	return tlsCert, leafX509, nil
}

func generateCA() (*x509.Certificate, *ecdsa.PrivateKey, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("generate CA key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, nil, nil, err
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   caCommonName,
			Organization: []string{"LanLens Local"},
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(caValidity),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("create CA cert: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("parse CA cert: %w", err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return cert, key, caPEM, nil
}

func generateLeaf(caCert *x509.Certificate, caKey *ecdsa.PrivateKey, dnsNames []string, ips []net.IP) (*x509.Certificate, *ecdsa.PrivateKey, []byte, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("generate leaf key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, nil, nil, nil, err
	}
	now := time.Now().UTC()
	cn := "localhost"
	if len(dnsNames) > 0 {
		cn = dnsNames[0]
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   cn,
			Organization: []string{"LanLens Local"},
		},
		NotBefore:   now.Add(-5 * time.Minute),
		NotAfter:    now.Add(leafValidity),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:    dnsNames,
		IPAddresses: ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("create leaf cert: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("parse leaf cert: %w", err)
	}
	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM, err := marshalECKeyPEM(key)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	return cert, key, leafPEM, keyPEM, nil
}

func leafValidFor(leaf, ca *x509.Certificate, dnsNames []string, ips []net.IP) bool {
	if time.Until(leaf.NotAfter) < leafRenewBefore {
		return false
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool}); err != nil {
		return false
	}
	for _, dns := range dnsNames {
		if !slices.Contains(leaf.DNSNames, dns) {
			return false
		}
	}
	for _, ip := range ips {
		found := false
		for _, lip := range leaf.IPAddresses {
			if lip.Equal(ip) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func buildDNSNames(hostname string) []string {
	names := []string{"localhost"}
	h := strings.TrimSpace(strings.ToLower(hostname))
	if h == "" {
		if osHost, err := os.Hostname(); err == nil {
			h = strings.TrimSpace(strings.ToLower(osHost))
		}
	}
	if h != "" && h != "localhost" {
		names = append(names, h)
		if !strings.HasSuffix(h, ".local") {
			names = append(names, h+".local")
		}
	}
	return names
}

func buildIPList(extra []net.IP) []net.IP {
	ips := []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}
	for _, ip := range extra {
		if ip == nil {
			continue
		}
		if ip4 := ip.To4(); ip4 != nil {
			ip = ip4
		}
		exists := false
		for _, existing := range ips {
			if existing.Equal(ip) {
				exists = true
				break
			}
		}
		if !exists {
			ips = append(ips, ip)
		}
	}
	return ips
}

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	n, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, fmt.Errorf("generate serial: %w", err)
	}
	return n, nil
}

func parseCertPEM(data []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("invalid cert PEM")
	}
	return x509.ParseCertificate(block.Bytes)
}

func parseECKeyPEM(data []byte) (*ecdsa.PrivateKey, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("invalid key PEM")
	}
	if k, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		return k, nil
	}
	pk, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	ecKey, ok := pk.(*ecdsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("expected ECDSA private key")
	}
	return ecKey, nil
}

func marshalECKeyPEM(key *ecdsa.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("marshal EC key: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), nil
}

func writeFileStrict(path string, data []byte, mode os.FileMode) error {
	if err := os.WriteFile(path, data, mode); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	return os.Chmod(path, mode)
}

func formatFingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	hexStr := strings.ToUpper(hex.EncodeToString(sum[:]))
	var parts []string
	for i := 0; i < len(hexStr); i += 4 {
		parts = append(parts, hexStr[i:i+4])
	}
	return strings.Join(parts, ":")
}

func wrapBase64(s string, width int) string {
	var out strings.Builder
	for i := 0; i < len(s); i += width {
		end := i + width
		if end > len(s) {
			end = len(s)
		}
		out.WriteString("      ")
		out.WriteString(s[i:end])
		if end < len(s) {
			out.WriteByte('\n')
		}
	}
	return out.String()
}

func deterministicUUID(seed []byte, variant byte) string {
	var b [16]byte
	copy(b[:], seed)
	b[15] ^= variant
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08X-%04X-%04X-%04X-%012X", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
