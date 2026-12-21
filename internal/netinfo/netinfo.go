package netinfo

import (
	"net"
	"os"
	"strings"
)

// Info describes the host's detected local-network addresses.
type Info struct {
	Hostname    string
	MDNSHost    string
	PrimaryIPv4 string
	IPs         []net.IP
}

var excludedPrefixes = []string{
	"lo",
	"docker",
	"br-",
	"veth",
	"virbr",
	"tailscale",
	"wg",
	"tun",
	"tap",
	"cni",
	"flannel",
	"zt",
	"utun",
}

// DetectLAN discovers private local-network addresses while ignoring loopback,
// down, container-bridge, and VPN interfaces.
func DetectLAN(advertiseIP string) Info {
	host, _ := os.Hostname()
	host = strings.TrimSpace(host)
	if host == "" {
		host = "localhost"
	}
	mdns := host
	if !strings.HasSuffix(strings.ToLower(mdns), ".local") {
		mdns = host + ".local"
	}

	info := Info{
		Hostname: host,
		MDNSHost: mdns,
	}

	if adv := strings.TrimSpace(advertiseIP); adv != "" {
		if parsed := net.ParseIP(adv); parsed != nil {
			if ip4 := parsed.To4(); ip4 != nil {
				info.PrimaryIPv4 = ip4.String()
				info.IPs = append(info.IPs, ip4)
			} else {
				info.IPs = append(info.IPs, parsed)
			}
			return info
		}
	}

	ifaces, err := net.Interfaces()
	if err != nil {
		return info
	}

	var bestScore int = -1
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		if IsExcludedInterface(iface.Name) {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			ip := extractIP(addr)
			if ip == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsMulticast() {
				continue
			}
			if ip4 := ip.To4(); ip4 != nil {
				if !IsPrivateLANIPv4(ip4) {
					continue
				}
				info.IPs = appendUniqueIP(info.IPs, ip4)
				score := interfacePriority(iface.Name, ip4)
				if score > bestScore {
					bestScore = score
					info.PrimaryIPv4 = ip4.String()
				}
			} else if isPrivateIPv6(ip) {
				info.IPs = appendUniqueIP(info.IPs, ip)
			}
		}
	}

	return info
}

// IsExcludedInterface reports whether an interface name belongs to loopback,
// container bridges, or VPN tunnels that should not be advertised as local LAN.
func IsExcludedInterface(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	for _, prefix := range excludedPrefixes {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	return false
}

// IsPrivateLANIPv4 reports whether ip is in RFC 1918 private space.
func IsPrivateLANIPv4(ip net.IP) bool {
	ip4 := ip.To4()
	if ip4 == nil {
		return false
	}
	switch {
	case ip4[0] == 192 && ip4[1] == 168:
		return true
	case ip4[0] == 10:
		return true
	case ip4[0] == 172 && ip4[1] >= 16 && ip4[1] <= 31:
		return true
	default:
		return false
	}
}

func isPrivateIPv6(ip net.IP) bool {
	return len(ip) == net.IPv6len && (ip[0]&0xfe) == 0xfc
}

func interfacePriority(name string, ip4 net.IP) int {
	lower := strings.ToLower(name)
	score := 0
	// Prefer wired Ethernet over Wi-Fi for best LAN bandwidth.
	switch {
	case strings.HasPrefix(lower, "en"), strings.HasPrefix(lower, "eth"):
		score += 100
	case strings.HasPrefix(lower, "wl"), strings.HasPrefix(lower, "wlan"):
		score += 80
	default:
		score += 10
	}
	if ip4[0] == 192 && ip4[1] == 168 {
		score += 5
	}
	return score
}

func extractIP(addr net.Addr) net.IP {
	switch v := addr.(type) {
	case *net.IPNet:
		return v.IP
	case *net.IPAddr:
		return v.IP
	default:
		return nil
	}
}

func appendUniqueIP(list []net.IP, ip net.IP) []net.IP {
	for _, existing := range list {
		if existing.Equal(ip) {
			return list
		}
	}
	return append(list, ip)
}
