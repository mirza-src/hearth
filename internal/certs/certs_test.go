package certs

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"encoding/xml"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEnsureCertsEphemeral(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "should-not-exist")
	bundle, err := EnsureCerts(Config{
		Dir:       dir,
		Ephemeral: true,
		Hostname:  "testhost",
		IPs:       []net.IP{net.ParseIP("192.168.178.50")},
	})
	if err != nil {
		t.Fatalf("EnsureCerts ephemeral: %v", err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("ephemeral mode must not create directory %s", dir)
	}
	if !bundle.Ephemeral {
		t.Fatal("expected Ephemeral=true")
	}
	if bundle.CACert.PublicKeyAlgorithm != x509.ECDSA {
		t.Fatalf("expected ECDSA CA, got %v", bundle.CACert.PublicKeyAlgorithm)
	}
	if bundle.TLSConfig().MinVersion != tls.VersionTLS13 {
		t.Fatalf("expected TLS 1.3 minimum, got %x", bundle.TLSConfig().MinVersion)
	}

	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(bundle.CAPEM) {
		t.Fatal("failed to parse CA PEM")
	}
	for _, host := range []string{"127.0.0.1", "localhost", "testhost", "testhost.local", "192.168.178.50"} {
		if _, err := bundle.LeafX509.Verify(x509.VerifyOptions{
			Roots:   pool,
			DNSName: host,
		}); err != nil {
			t.Fatalf("leaf cert failed verify for %q: %v", host, err)
		}
	}
}

func TestEnsureCertsPersistentAndRenewOnNewIP(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "tls")
	b1, err := EnsureCerts(Config{
		Dir:      dir,
		Hostname: "box",
		IPs:      []net.IP{net.ParseIP("192.168.1.10")},
	})
	if err != nil {
		t.Fatalf("first EnsureCerts: %v", err)
	}

	// Verify strict permissions on private keys.
	info, err := os.Stat(filepath.Join(dir, caKeyFilename))
	if err != nil {
		t.Fatalf("stat ca key: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected 0600 on ca.key, got %o", perm)
	}

	// Same inputs reuse existing CA and leaf.
	b2, err := EnsureCerts(Config{
		Dir:      dir,
		Hostname: "box",
		IPs:      []net.IP{net.ParseIP("192.168.1.10")},
	})
	if err != nil {
		t.Fatalf("second EnsureCerts: %v", err)
	}
	if b1.Fingerprint != b2.Fingerprint {
		t.Fatal("expected reused CA fingerprint")
	}
	if b1.LeafX509.SerialNumber.Cmp(b2.LeafX509.SerialNumber) != 0 {
		t.Fatal("expected reused leaf cert serial")
	}

	// New LAN IP regenerates leaf while preserving CA.
	b3, err := EnsureCerts(Config{
		Dir:      dir,
		Hostname: "box",
		IPs:      []net.IP{net.ParseIP("192.168.1.25")},
	})
	if err != nil {
		t.Fatalf("third EnsureCerts: %v", err)
	}
	if b1.Fingerprint != b3.Fingerprint {
		t.Fatal("expected CA fingerprint to stay stable on leaf renewal")
	}
	if b1.LeafX509.SerialNumber.Cmp(b3.LeafX509.SerialNumber) == 0 {
		t.Fatal("expected new leaf cert serial when LAN IP changed")
	}
}

func TestAppleMobileConfig(t *testing.T) {
	bundle, err := EnsureCerts(Config{Ephemeral: true, Hostname: "tvhost"})
	if err != nil {
		t.Fatalf("EnsureCerts: %v", err)
	}
	profile := AppleMobileConfig(bundle.CAPEM)

	var anyXML any
	if err := xml.Unmarshal(profile, &anyXML); err != nil {
		t.Fatalf("mobileconfig is not valid XML: %v", err)
	}

	block, _ := pem.Decode(bundle.CAPEM)
	if block == nil {
		t.Fatal("decode CA PEM")
	}
	b64Prefix := base64.StdEncoding.EncodeToString(block.Bytes)[:40]
	if !strings.Contains(string(profile), b64Prefix) {
		t.Fatal("mobileconfig missing base64 CA certificate data")
	}
}
