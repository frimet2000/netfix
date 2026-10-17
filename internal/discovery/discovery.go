// Package discovery announces this agent on the LAN over UDP broadcast and
// listens for other agents — the "who's out there" layer that works even
// when Windows Network Discovery / NetBIOS browsing is broken.
package discovery

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"sync"
	"time"
)

// Announce is the multicast/broadcast datagram every agent sends.
type Announce struct {
	Kind      string `json:"kind"`      // always "netfix"
	Version   string `json:"version"`
	NodeID    string `json:"nodeId"`
	Name      string `json:"name"`
	IP        string `json:"ip"`
	AgentPort int    `json:"agentPort"`
	UIPort    int    `json:"uiPort"`
	Workgroup string `json:"workgroup,omitempty"`
	Paired    bool   `json:"paired"` // has an encrypted-channel key
}

// PeerSeen is emitted whenever any announce arrives (including our own).
type PeerSeen struct {
	Addr string
	Msg  Announce
}

// Service runs the announce/listen loops.
type Service struct {
	port    int
	self    Announce
	lg      Logger
	mu      sync.Mutex
	seen    map[string]time.Time
	OnPeer  func(PeerSeen)
}

type Logger interface {
	Info(src, format string, args ...any)
	Warn(src, format string, args ...any)
	Debug(src, format string, args ...any)
}

func New(port int, self Announce, lg Logger) *Service {
	return &Service{
		port: port,
		self: self,
		lg:   lg,
		seen: map[string]time.Time{},
	}
}

// Start binds the UDP socket and launches announce + listen loops.
func (s *Service) Start(ctx context.Context) error {
	addr, err := net.ResolveUDPAddr("udp4", fmt.Sprintf(":%d", s.port))
	if err != nil {
		return err
	}
	conn, err := net.ListenUDP("udp4", addr)
	if err != nil {
		return fmt.Errorf("listen udp %d: %w", s.port, err)
	}
	s.lg.Info("disc", "listening for UDP announces on :%d", s.port)

	go s.listenLoop(ctx, conn)
	go s.announceLoop(ctx, conn)
	return nil
}

// UpdateSelf changes what this agent announces (e.g. after pairing).
func (s *Service) UpdateSelf(f func(*Announce)) {
	s.mu.Lock()
	f(&s.self)
	s.mu.Unlock()
}

func (s *Service) announceLoop(ctx context.Context, conn *net.UDPConn) {
	t := time.NewTicker(3 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.mu.Lock()
			payload, _ := json.Marshal(s.self)
			s.mu.Unlock()
			dst := &net.UDPAddr{IP: net.IPv4bcast, Port: s.port}
			_, _ = conn.WriteToUDP(payload, dst)
			// Also send to subnet directed broadcasts.
			s.mu.Lock()
			for _, ip := range directedBroadcasts() {
				_, _ = conn.WriteToUDP(payload, &net.UDPAddr{IP: ip, Port: s.port})
			}
			s.mu.Unlock()
		}
	}
	// first send immediately happens via ticker's first tick at 3s — we also
	// fire once below on Start through a direct call.
}

// AnnounceOnce sends a single immediate announce (called from Start).
func (s *Service) AnnounceOnce(conn *net.UDPConn) {
	payload, _ := json.Marshal(s.self)
	_, _ = conn.WriteToUDP(payload, &net.UDPAddr{IP: net.IPv4bcast, Port: s.port})
}

func (s *Service) listenLoop(ctx context.Context, conn *net.UDPConn) {
	buf := make([]byte, 4096)
	for {
		select {
		case <-ctx.Done():
			_ = conn.Close()
			return
		default:
		}
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, from, err := conn.ReadFromUDP(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			if ctx.Err() != nil {
				return
			}
			s.lg.Warn("disc", "UDP read error: %v", err)
			continue
		}
		var msg Announce
		if json.Unmarshal(buf[:n], &msg) != nil || msg.Kind != "netfix" {
			continue
		}
		if msg.IP == "" {
			msg.IP = from.IP.String()
		}
		if msg.NodeID == s.self.NodeID {
			continue // ignore ourselves
		}
		seen := func() {
			s.mu.Lock()
			s.seen[msg.NodeID] = time.Now()
			s.mu.Unlock()
		}
		seen()
		if s.OnPeer != nil {
			s.OnPeer(PeerSeen{Addr: from.String(), Msg: msg})
		}
	}
}

// LastSeen returns when a node id was last heard from.
func (s *Service) LastSeen(id string) (time.Time, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.seen[id]
	return t, ok
}

// directedBroadcasts computes per-interface broadcast addresses (/24-ish).
func directedBroadcasts() []net.IP {
	var out []net.IP
	ifaces, err := net.Interfaces()
	if err != nil {
		return out
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok || ipn.IP.To4() == nil || ipn.IP.IsLoopback() {
				continue
			}
			bc := make(net.IP, len(ipn.IP.To4()))
			for i := range ipn.IP.To4() {
				bc[i] = ipn.IP.To4()[i] | ^ipn.Mask[i]
			}
			out = append(out, bc)
		}
	}
	return out
}

// LocalIPv4s lists this machine's non-loopback v4 addresses.
func LocalIPv4s() []string {
	var out []string
	ifaces, _ := net.Interfaces()
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := iface.Addrs()
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if ok && ipn.IP.To4() != nil {
				out = append(out, ipn.IP.To4().String())
			}
		}
	}
	return out
}

// Subnets returns the /24 networks this host belongs to (for sweeping).
func Subnets() []*net.IPNet {
	var out []*net.IPNet
	ifaces, _ := net.Interfaces()
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := iface.Addrs()
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok || ipn.IP.To4() == nil {
				continue
			}
			mask := ipn.Mask
			if len(mask) == 16 {
				mask = mask[12:]
			}
			// Only sweep /24s and smaller — bigger ranges waste time.
			ones, _ := mask.Size()
			if ones >= 24 {
				out = append(out, &net.IPNet{IP: ipn.IP.To4(), Mask: net.CIDRMask(ones, 32)})
			}
		}
	}
	return out
}
// PreferredIPv4 picks this machine's LAN address: the source address of the
// default route (no packet is sent — a UDP "connect" only selects a route),
// else the first private non-link-local address. Link-local 169.254.x
// addresses (VirtualBox, VMware, idle adapters) are never chosen while a real
// address exists.
func PreferredIPv4() string {
	if c, err := net.Dial("udp4", "192.0.2.1:9"); err == nil { // TEST-NET-1, never routed
		ip := c.LocalAddr().(*net.UDPAddr).IP.To4()
		_ = c.Close()
		if ip != nil && !ip.IsLinkLocalUnicast() && !ip.IsLoopback() {
			return ip.String()
		}
	}
	return pickIPv4(LocalIPv4s())
}

func pickIPv4(ips []string) string {
	var fallback string
	for _, s := range ips {
		ip := net.ParseIP(s).To4()
		if ip == nil || ip.IsLinkLocalUnicast() || ip.IsLoopback() {
			continue
		}
		if ip.IsPrivate() {
			return s
		}
		if fallback == "" {
			fallback = s
		}
	}
	if fallback != "" {
		return fallback
	}
	if len(ips) > 0 {
		return ips[0]
	}
	return "127.0.0.1"
}
