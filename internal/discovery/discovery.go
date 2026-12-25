package discovery

import (
	"context"
	"encoding/json"
	"log"
	"net"
	"strings"
	"time"

	"github.com/mirza-src/hearth/internal/auth"
	"github.com/mirza-src/hearth/internal/netinfo"
)

const (
	// ProtocolVersion is the UDP LAN discovery wire version.
	ProtocolVersion = 1
	// DefaultMulticastAddr is the IPv4 multicast group for Hearth discovery.
	DefaultMulticastAddr = "239.255.77.77:47843"
	// DefaultBroadcastAddr is the fallback IPv4 broadcast target for discovery.
	DefaultBroadcastAddr = "255.255.255.255:47843"
	// DefaultInterval is how often active meetings are announced on the LAN.
	DefaultInterval = 2 * time.Second
)

// ProbePacket is sent by clients searching for active Hearth meetings on the LAN.
type ProbePacket struct {
	Type string `json:"type"`
	V    int    `json:"v"`
}

// AnnouncePacket advertises a single active meeting over UDP multicast/broadcast.
type AnnouncePacket struct {
	Type             string          `json:"type"`
	V                int             `json:"v"`
	MeetingID        string          `json:"meetingId"`
	Title            string          `json:"title"`
	HostName         string          `json:"hostName"`
	URL              string          `json:"url"`
	WSURL            string          `json:"wsUrl,omitempty"`
	AccessMode       auth.AccessMode `json:"accessMode"`
	ParticipantCount int             `json:"participantCount"`
	CertSHA256       string          `json:"certSha256,omitempty"`
}

// Config configures the UDP LAN discovery broadcaster.
type Config struct {
	MeetingsFn    func() []auth.MeetingSummary
	BaseURL       string
	WSURL         string
	CertSHA256    string
	Interval      time.Duration
	MulticastAddr string
	BroadcastAddr string
}

// Broadcaster announces active meetings on the local network and answers hearth-probe packets.
type Broadcaster struct {
	cfg Config
}

// NewBroadcaster constructs a LAN discovery broadcaster with sensible defaults.
func NewBroadcaster(cfg Config) *Broadcaster {
	if cfg.Interval <= 0 {
		cfg.Interval = DefaultInterval
	}
	if strings.TrimSpace(cfg.MulticastAddr) == "" {
		cfg.MulticastAddr = DefaultMulticastAddr
	}
	if strings.TrimSpace(cfg.BroadcastAddr) == "" {
		cfg.BroadcastAddr = DefaultBroadcastAddr
	}
	return &Broadcaster{cfg: cfg}
}

// BuildAnnouncements encodes active meeting summaries into hearth-announce packets.
func BuildAnnouncements(meetings []auth.MeetingSummary, baseURL, wsURL, certSHA256 string) []AnnouncePacket {
	out := make([]AnnouncePacket, 0, len(meetings))
	for _, m := range meetings {
		out = append(out, AnnouncePacket{
			Type:             "hearth-announce",
			V:                ProtocolVersion,
			MeetingID:        m.ID,
			Title:            m.Title,
			HostName:         m.HostName,
			URL:              baseURL,
			WSURL:            wsURL,
			AccessMode:       m.AccessMode,
			ParticipantCount: m.ParticipantCount,
			CertSHA256:       certSHA256,
		})
	}
	return out
}

// activeLANInterfaces returns up, non-loopback, non-excluded IPv4 interfaces along with
// their subnet-directed broadcast addresses (e.g., 192.168.178.255:47843).
func activeLANInterfaces(port int) ([]net.Interface, []*net.UDPAddr) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, nil
	}
	var usable []net.Interface
	var bcasts []*net.UDPAddr
	seenBcast := make(map[string]bool)

	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		if netinfo.IsExcludedInterface(iface.Name) {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		hasIPv4 := false
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip4 := ipNet.IP.To4()
			if ip4 == nil || ip4.IsLoopback() || len(ipNet.Mask) != net.IPv4len {
				continue
			}
			hasIPv4 = true
			bcast := make(net.IP, net.IPv4len)
			for i := 0; i < net.IPv4len; i++ {
				bcast[i] = ip4[i] | ^ipNet.Mask[i]
			}
			key := bcast.String()
			if !seenBcast[key] {
				seenBcast[key] = true
				bcasts = append(bcasts, &net.UDPAddr{IP: bcast, Port: port})
			}
		}
		if hasIPv4 {
			usable = append(usable, iface)
		}
	}
	return usable, bcasts
}

// Start runs the discovery announcer and probe responder until ctx is canceled.
// If multicast/UDP bind fails (e.g., restricted environments), it logs a warning and returns cleanly.
func (b *Broadcaster) Start(ctx context.Context) {
	if b.cfg.MeetingsFn == nil {
		return
	}
	mcastAddr, err := net.ResolveUDPAddr("udp4", b.cfg.MulticastAddr)
	if err != nil {
		log.Printf("discovery: resolve multicast %s failed: %v (disabled)", b.cfg.MulticastAddr, err)
		return
	}
	bcastAddr, err := net.ResolveUDPAddr("udp4", b.cfg.BroadcastAddr)
	if err != nil {
		log.Printf("discovery: resolve broadcast %s failed: %v", b.cfg.BroadcastAddr, err)
		bcastAddr = nil
	}

	// Primary socket binds 0.0.0.0:port so we receive broadcast (255.255.255.255 / subnet)
	// and unicast hearth-probe packets on Linux.
	udpConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: mcastAddr.Port})
	if err != nil {
		log.Printf("discovery: UDP bind %d failed: %v (disabled)", mcastAddr.Port, err)
		return
	}
	defer udpConn.Close()

	sendConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		sendConn = udpConn
	} else {
		defer sendConn.Close()
	}

	var mcastConns []*net.UDPConn
	ifaces, _ := activeLANInterfaces(mcastAddr.Port)
	for _, iface := range ifaces {
		if iface.Flags&net.FlagMulticast == 0 {
			continue
		}
		ic := iface
		mc, err := net.ListenMulticastUDP("udp4", &ic, mcastAddr)
		if err != nil {
			continue
		}
		mcastConns = append(mcastConns, mc)
	}
	if len(mcastConns) == 0 {
		if mc, err := net.ListenMulticastUDP("udp4", nil, mcastAddr); err == nil {
			mcastConns = append(mcastConns, mc)
		}
	}

	go func() {
		<-ctx.Done()
		_ = udpConn.Close()
		for _, mc := range mcastConns {
			_ = mc.Close()
		}
	}()

	go b.readLoop(ctx, udpConn, sendConn)
	for _, mc := range mcastConns {
		defer mc.Close()
		go b.readLoop(ctx, mc, sendConn)
	}

	ticker := time.NewTicker(b.cfg.Interval)
	defer ticker.Stop()

	b.announceAll(sendConn, mcastAddr, bcastAddr)
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			b.announceAll(sendConn, mcastAddr, bcastAddr)
		}
	}
}

func (b *Broadcaster) readLoop(ctx context.Context, conn, sendConn *net.UDPConn) {
	buf := make([]byte, 2048)
	for {
		n, remote, err := conn.ReadFromUDP(buf)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			continue
		}
		var probe ProbePacket
		if err := json.Unmarshal(buf[:n], &probe); err != nil {
			continue
		}
		if probe.Type != "hearth-probe" || probe.V != ProtocolVersion {
			continue
		}
		b.sendAnnouncementsTo(sendConn, remote)
	}
}

func (b *Broadcaster) announceAll(conn *net.UDPConn, mcastAddr, bcastAddr *net.UDPAddr) {
	meetings := b.cfg.MeetingsFn()
	if len(meetings) == 0 {
		return
	}
	packets := BuildAnnouncements(meetings, b.cfg.BaseURL, b.cfg.WSURL, b.cfg.CertSHA256)
	_, subnetBcasts := activeLANInterfaces(mcastAddr.Port)

	for _, pkt := range packets {
		data, err := json.Marshal(pkt)
		if err != nil {
			continue
		}
		_, _ = conn.WriteToUDP(data, mcastAddr)
		if bcastAddr != nil {
			_, _ = conn.WriteToUDP(data, bcastAddr)
		}
		for _, sb := range subnetBcasts {
			_, _ = conn.WriteToUDP(data, sb)
		}
	}
}

func (b *Broadcaster) sendAnnouncementsTo(conn *net.UDPConn, target *net.UDPAddr) {
	meetings := b.cfg.MeetingsFn()
	if len(meetings) == 0 {
		return
	}
	packets := BuildAnnouncements(meetings, b.cfg.BaseURL, b.cfg.WSURL, b.cfg.CertSHA256)
	for _, pkt := range packets {
		data, err := json.Marshal(pkt)
		if err != nil {
			continue
		}
		_, _ = conn.WriteToUDP(data, target)
	}
}
