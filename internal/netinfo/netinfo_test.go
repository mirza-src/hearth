package netinfo

import (
	"net"
	"testing"
)

func TestIsExcludedInterface(t *testing.T) {
	excluded := []string{"lo", "docker0", "br-abc123", "veth1234", "virbr0", "tailscale0", "wg0", "tun0", "tap1", "cni0", "flannel.1"}
	for _, name := range excluded {
		if !IsExcludedInterface(name) {
			t.Errorf("expected %q to be excluded", name)
		}
	}
	allowed := []string{"eth0", "enp4s0", "eno1", "wlo1", "wlan0", "en0"}
	for _, name := range allowed {
		if IsExcludedInterface(name) {
			t.Errorf("expected %q to be allowed", name)
		}
	}
}

func TestIsPrivateLANIPv4(t *testing.T) {
	priv := []string{"192.168.178.65", "10.0.0.5", "172.16.0.1", "172.31.255.254"}
	for _, s := range priv {
		if !IsPrivateLANIPv4(net.ParseIP(s)) {
			t.Errorf("expected %q to be private LAN IPv4", s)
		}
	}
	nonPriv := []string{"127.0.0.1", "100.74.1.40", "8.8.8.8", "172.15.0.1", "172.32.0.1", "169.254.1.1"}
	for _, s := range nonPriv {
		if IsPrivateLANIPv4(net.ParseIP(s)) {
			t.Errorf("expected %q NOT to be private LAN IPv4", s)
		}
	}
}

func TestDetectLANAdvertiseOverride(t *testing.T) {
	info := DetectLAN("192.168.50.99")
	if info.PrimaryIPv4 != "192.168.50.99" {
		t.Fatalf("expected override IP, got %q", info.PrimaryIPv4)
	}
	if len(info.IPs) != 1 || info.IPs[0].String() != "192.168.50.99" {
		t.Fatalf("unexpected IPs: %v", info.IPs)
	}
}

func TestInterfacePriority(t *testing.T) {
	eth := interfacePriority("enp4s0", net.ParseIP("192.168.1.2").To4())
	wifi := interfacePriority("wlo1", net.ParseIP("192.168.1.3").To4())
	if eth <= wifi {
		t.Fatalf("expected Ethernet (%d) > Wi-Fi (%d)", eth, wifi)
	}
}
