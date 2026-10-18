// Package agent is the orchestrator: it owns shared state, wires discovery,
// the peer transport and the diagnostics engine, and runs the connect
// pipeline that pairs two machines and repairs the path between them.
package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"netfix/internal/i18n"
	"os"
	"sort"
	"sync"
	"time"

	"netfix/internal/config"
	"netfix/internal/diag"
	"netfix/internal/discovery"
	"netfix/internal/event"
	"netfix/internal/fix"
	"netfix/internal/log"
	"netfix/internal/peer"
	"netfix/internal/shares"
	"netfix/internal/smbprobe"
	"netfix/internal/update"
	"netfix/internal/wsd"
)

// MachineState is everything the UI shows about one computer.
type MachineState struct {
	ID           string           `json:"id"`
	Name         string           `json:"name"`
	IP           string           `json:"ip"`
	IsSelf       bool             `json:"isSelf"`
	HasAgent     bool             `json:"hasAgent"`
	AgentAddr    string           `json:"agentAddr"`
	SMB          *smbprobe.Result `json:"smb,omitempty"`
	Online       bool             `json:"online"`
	LastSeen     time.Time        `json:"lastSeen"`
	Snapshot     *diag.Snapshot   `json:"snapshot,omitempty"`
	Issues       []diag.Issue     `json:"issues"`
	Watching     bool             `json:"watching"`     // configured peer vs scanned-only host
	Reachability string           `json:"reachability"` // ok | refused | timeout | unknown
	Version      string           `json:"version,omitempty"`
}

// PipelineStep is one line of the connect flow shown live in the UI.
type PipelineStep struct {
	Key    string    `json:"key"`
	Title  i18n.Text `json:"title"`
	Status string    `json:"status"` // pending | running | done | failed
	Detail i18n.Text `json:"detail"`
	At     int64     `json:"at,omitempty"`
}

// PipelineRun is the live state of the last/running connection attempt.
type PipelineRun struct {
	Running  bool           `json:"running"`
	Target   string         `json:"target"`
	Started  int64          `json:"started"`
	Done     int64          `json:"done,omitempty"`
	Steps    []PipelineStep `json:"steps"`
	Fixes    []fix.Result   `json:"fixes"`
	Verified bool           `json:"verified"`
	Summary  i18n.Text      `json:"summary"`
}

// Agent holds all runtime state.
type Agent struct {
	Cfg *config.Config
	Lg  *log.Logger
	Bus *event.Bus

	mu       sync.RWMutex
	machines map[string]*MachineState // keyed by IP
	pipeline PipelineRun
	shadow   diag.Snapshot           // last local snapshot
	peers    map[string]*peer.Client // keyed by IP
	lastErr  string

	// Upd spreads signed new versions between agents (nil = disabled).
	Upd *update.Manager

	acct accountState
}

func New(cfg *config.Config, lg *log.Logger, bus *event.Bus) *Agent {
	return &Agent{
		Cfg:      cfg,
		Lg:       lg,
		Bus:      bus,
		machines: map[string]*MachineState{},
		peers:    map[string]*peer.Client{},
		acct:     accountState{peerFP: map[string]string{}, pairTried: map[string]time.Time{}},
	}
}

// ---- RPC handler for inbound peer requests ----

func (a *Agent) handleRPC(ctx context.Context, method string, params json.RawMessage) (any, error) {
	switch method {
	case "ping":
		return map[string]any{"name": a.Cfg.NodeName, "id": a.Cfg.NodeID, "version": config.Version,
			"paired": a.paired(), "account": a.shareFP(), "at": time.Now().Unix()}, nil
	case "pair.set":
		return a.rpcPairSet(params)
	case "account.apply":
		return a.rpcAccountApply(ctx, params)
	case "account.remove":
		return a.rpcAccountRemove(ctx)
	case "wsd.probe":
		pctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		return wsd.Probe(pctx, a.selfIP(), 3*time.Second)
	case "shares.list":
		return shares.List(ctx, "")
	case "update.info":
		if a.Upd == nil {
			return nil, fmt.Errorf("updates disabled")
		}
		return a.Upd.Info()
	case "update.chunk":
		if a.Upd == nil {
			return nil, fmt.Errorf("updates disabled")
		}
		var p struct {
			Offset int64 `json:"offset"`
			Length int64 `json:"length"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return a.Upd.Chunk(p.Offset, p.Length)
	case "diag.run":
		a.Lg.Info("agent", "remote diagnostics requested")
		snap := a.RunLocalDiag(ctx)
		return snap, nil
	case "fix.run":
		var p struct {
			IDs  []string `json:"ids"`
			Args fix.Args `json:"args"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		results := fix.RunAll(ctx, p.IDs, p.Args)
		return results, nil
	case "probe.ask":
		var p struct {
			Target string `json:"target"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		res := smbprobe.Probe(ctx, p.Target, 3*time.Second)
		return res, nil
	case "state.get":
		return a.StateSnapshot(), nil
	default:
		return nil, fmt.Errorf("unknown method %s", method)
	}
}

// ---- machine map ----

func (a *Agent) upsertMachine(ip string, mut func(*MachineState)) *MachineState {
	a.mu.Lock()
	m, ok := a.machines[ip]
	if !ok {
		m = &MachineState{IP: ip, ID: ip, Online: false, Reachability: "unknown", Issues: []diag.Issue{}}
		a.machines[ip] = m
	}
	mut(m)
	m.LastSeen = time.Now()
	m.Online = true
	snap := *m
	a.mu.Unlock()
	a.Bus.Publish("machine", snap)
	return m
}

// Machines returns a stable snapshot of the machine map.
func (a *Agent) Machines() []MachineState {
	a.mu.RLock()
	defer a.mu.RUnlock()
	out := make([]MachineState, 0, len(a.machines))
	for _, m := range a.machines {
		out = append(out, *m)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].IsSelf != out[j].IsSelf {
			return out[i].IsSelf
		}
		return out[i].Name < out[j].Name
	})
	return out
}

// ConfigView is a copy-safe projection of the config for JSON output
// (the real Config carries a mutex and must never be copied wholesale).
type ConfigView struct {
	NodeID     string        `json:"nodeId"`
	NodeName   string        `json:"nodeName"`
	AgentPort  int           `json:"agentPort"`
	DiscPort   int           `json:"discPort"`
	UIPort     int           `json:"uiPort"`
	AutoFix    bool          `json:"autoFix"`
	ScanSubnet bool          `json:"scanSubnet"`
	Peers      []config.Peer `json:"peers"`
}

func (a *Agent) configView() ConfigView {
	c := a.Cfg
	return ConfigView{
		NodeID: c.NodeID, NodeName: c.NodeName,
		AgentPort: c.AgentPort, DiscPort: c.DiscPort, UIPort: c.UIPort,
		AutoFix: c.AutoFix, ScanSubnet: c.ScanSubnet,
		Peers: c.SnapshotPeers(),
	}
}

// StateSnapshot is what GET /api/state returns.
type StateSnapshot struct {
	Self     MachineState   `json:"self"`
	Machines []MachineState `json:"machines"`
	Issues   []diag.Issue   `json:"issues"`
	Pipeline PipelineRun    `json:"pipeline"`
	Config   ConfigView     `json:"config"`
	RecentKB []string       `json:"recentKBs"`
	Now      int64          `json:"now"`
	Version  string         `json:"version"`
	Update   update.Status  `json:"update"`
}

func (a *Agent) StateSnapshot() StateSnapshot {
	a.mu.RLock()
	defer a.mu.RUnlock()
	snap := StateSnapshot{
		Machines: []MachineState{},
		Issues:   []diag.Issue{},
		Pipeline: a.pipeline,
		Config:   a.configView(),
		Now:      time.Now().Unix(),
		Version:  config.Version,
	}
	if a.Upd != nil {
		snap.Update = a.Upd.Status()
	}
	if self, ok := a.machines[a.selfIP()]; ok {
		snap.Self = *self
	} else {
		snap.Self = MachineState{Name: a.Cfg.NodeName, IP: a.selfIP(), IsSelf: true, Online: true, Version: config.Version}
	}
	if snap.Self.Snapshot != nil {
		snap.RecentKB = snap.Self.Snapshot.RecentKBs
	}
	for _, m := range a.machines {
		c := *m
		// copy issues slice to avoid races while UI reads concurrently
		iss := make([]diag.Issue, len(c.Issues))
		copy(iss, c.Issues)
		c.Issues = iss
		snap.Machines = append(snap.Machines, c)
		snap.Issues = append(snap.Issues, iss...)
	}
	sort.Slice(snap.Machines, func(i, j int) bool {
		if snap.Machines[i].IsSelf != snap.Machines[j].IsSelf {
			return snap.Machines[i].IsSelf
		}
		return snap.Machines[i].Name < snap.Machines[j].Name
	})
	sort.Slice(snap.Issues, func(i, j int) bool {
		return severityRank(snap.Issues[i].Severity) < severityRank(snap.Issues[j].Severity)
	})
	return snap
}

func severityRank(s diag.Severity) int {
	switch s {
	case diag.Critical:
		return 0
	case diag.Warn:
		return 1
	default:
		return 2
	}
}

func (a *Agent) selfIP() string {
	if env := os.Getenv("NETFIX_SELF_IP"); env != "" {
		return env // dev/test override: pin an instance to a loopback alias
	}
	return discovery.PreferredIPv4()
}

// ---- local diag ----

// StartPeerServer starts the inbound RPC listener on the configured agent
// port. All inbound frames are sealed with the shared pairing key.
func (a *Agent) StartPeerServer(ctx context.Context) error {
	key := peer.DeriveKey(a.Cfg.Key, "", "")
	srv := peer.NewServer(a.Cfg.AgentPort, key, peer.Hello{
		Kind: "hello", NodeID: a.Cfg.NodeID, Name: a.Cfg.NodeName,
		IP: a.selfIP(), AgentPort: a.Cfg.AgentPort, Version: config.Version,
	}, a.handleRPC, a.Lg)
	a.acct.srv = srv
	return srv.Start(ctx)
}

// RunLocalDiag executes the full diagnostics and stores the snapshot.
func (a *Agent) RunLocalDiag(ctx context.Context) diag.Snapshot {
	host, _ := hostnameSafe()
	r := diag.NewRunner(host)
	snap := r.RunFull(ctx)

	a.mu.Lock()
	a.shadow = snap
	ip := a.selfIP()
	m := a.machines[ip]
	if m == nil {
		m = &MachineState{IP: ip, ID: ip, IsSelf: true}
		a.machines[ip] = m
	}
	m.IsSelf = true
	m.Name = a.Cfg.NodeName
	m.Snapshot = &snap
	m.Issues = snap.Issues
	m.Online = true
	m.LastSeen = time.Now()
	m.HasAgent = true
	a.mu.Unlock()

	a.Lg.Info("diag", "local diagnostics done: %d issues", len(snap.Issues))
	a.Bus.Publish("snapshot", snap)
	return snap
}

func hostnameSafe() (string, error) {
	h, err := os.Hostname()
	if err != nil {
		return "WORKGROUP-PC", err
	}
	return h, nil
}

// ---- remote helper calls ----

// callPeer returns a live client to ip, dialing on demand.
func (a *Agent) callPeer(ctx context.Context, ip, port string) (*peer.Client, error) {
	a.mu.RLock()
	cl, ok := a.peers[ip]
	a.mu.RUnlock()
	if ok {
		return cl, nil
	}
	addr := net.JoinHostPort(ip, port)
	var peerID string
	a.mu.RLock()
	if m := a.machines[ip]; m != nil {
		peerID = m.ID
	}
	a.mu.RUnlock()

	key := peer.DeriveKey(a.Cfg.Key, a.Cfg.NodeID, peerID)
	cl, err := peer.Dial(ctx, addr, key, peer.Hello{
		Kind: "hello", NodeID: a.Cfg.NodeID, Name: a.Cfg.NodeName,
		IP: a.selfIP(), AgentPort: a.Cfg.AgentPort, Version: config.Version,
	}, a.Lg)
	if err != nil {
		return nil, err
	}
	a.mu.Lock()
	a.peers[ip] = cl
	a.mu.Unlock()
	return cl, nil
}

// dropPeer removes a dead client so the next call re-dials.
func (a *Agent) dropPeer(ip string) {
	a.mu.Lock()
	if cl, ok := a.peers[ip]; ok {
		cl.Close()
		delete(a.peers, ip)
	}
	a.mu.Unlock()
}

// maybeUpdateFrom pulls a newer signed build from a peer that reported one
// in its heartbeat. The download runs in the background; verification and
// the version check happen inside update.Manager.
func (a *Agent) maybeUpdateFrom(ip string, ping map[string]any, cl *peer.Client) {
	v, _ := ping["version"].(string)
	if a.Upd == nil || !a.Upd.Offer(v) {
		return
	}
	name, _ := ping["name"].(string)
	from := fmt.Sprintf("%s (%s)", name, ip)
	a.Lg.Info("update", "%s runs %s, this agent runs %s — updating", from, v, config.Version)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		defer cancel()
		_ = a.Upd.Pull(ctx, from, cl)
	}()
}

// ---- background loops ----

// Start wires discovery, runs an initial scan and periodic health checks.
func (a *Agent) Start(ctx context.Context) {
	// Seed machines from configured peers.
	for _, p := range a.Cfg.SnapshotPeers() {
		ip := p.IP
		if ip == "" {
			continue
		}
		a.upsertMachine(ip, func(m *MachineState) {
			m.Name = p.Name
			m.Watching = true
			m.AgentAddr = p.Addr
			if p.ID != "" {
				m.ID = p.ID
			}
			m.HasAgent = p.Addr != ""
		})
	}

	// Self machine entry.
	a.mu.Lock()
	ip := a.selfIP()
	if _, ok := a.machines[ip]; !ok {
		a.machines[ip] = &MachineState{IP: ip, IsSelf: true, Name: a.Cfg.NodeName, HasAgent: true, Online: true, Version: config.Version}
	}
	a.mu.Unlock()

	// Discovery announce/listen.
	d := discovery.New(a.Cfg.DiscPort, discovery.Announce{
		Kind: "netfix", Version: config.Version, NodeID: a.Cfg.NodeID,
		Name: a.Cfg.NodeName, IP: a.selfIP(), AgentPort: a.Cfg.AgentPort, UIPort: a.Cfg.UIPort,
		Paired: a.paired(),
	}, a.Lg)
	a.acct.disc = d
	d.OnPeer = func(ps discovery.PeerSeen) {
		a.onDiscovery(ps)
	}
	if err := d.Start(ctx); err != nil {
		a.Lg.Warn("agent", "UDP discovery failed to start: %v", err)
	}

	// Subnet sweep for hosts that run SMB but maybe no agent.
	if a.Cfg.ScanSubnet {
		go a.sweepLoop(ctx)
	}

	// Local diag immediately, then every 90s.
	go func() {
		a.RunLocalDiag(ctx)
		t := time.NewTicker(90 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				a.RunLocalDiag(ctx)
			}
		}
	}()

	// Heartbeat configured peers every 20s.
	go a.heartbeatLoop(ctx)

	// Sharing account: keep grants and stored logins current.
	go a.accountLoop(ctx)
	go func() {
		select {
		case <-ctx.Done():
		case <-time.After(30 * time.Second):
			a.syncCredentials()
		}
	}()
}

func (a *Agent) onDiscovery(ps discovery.PeerSeen) {
	msg := ps.Msg
	newPeer := a.upsertMachine(msg.IP, func(m *MachineState) {
		m.Name = msg.Name
		m.ID = msg.NodeID
		m.HasAgent = true
		m.AgentAddr = net.JoinHostPort(msg.IP, fmt.Sprint(msg.AgentPort))
		m.Version = msg.Version
	})
	if newPeer.IsSelf || msg.IP == a.selfIP() {
		return
	}
	if !msg.Paired {
		a.maybePair(msg.IP) // new install: bring it onto the encrypted channel
	}
	// Installing NetFix on a machine is what "joins" it: every agent heard on
	// the LAN becomes a persistent peer, watched by the heartbeat and included
	// in "repair all".
	added := a.Cfg.AddPeer(config.Peer{
		ID: msg.NodeID, IP: msg.IP, Name: msg.Name,
		Addr:    net.JoinHostPort(msg.IP, fmt.Sprint(msg.AgentPort)),
		AddedAt: time.Now().Unix(),
	})
	a.upsertMachine(msg.IP, func(m *MachineState) { m.Watching = true; m.Online = true })
	if added {
		if err := a.Cfg.Save(); err != nil {
			a.Lg.Warn("agent", "saving new computer failed: %v", err)
		}
		a.Lg.Info("agent", "new computer joined: %s (%s)", msg.Name, msg.IP)
	}
}

// sweepLoop probes every host in the local /24 for TCP/445 and agent ports.
func (a *Agent) sweepLoop(ctx context.Context) {
	t := time.NewTicker(60 * time.Second)
	defer t.Stop()
	a.sweepOnce(ctx) // immediate first pass
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			a.sweepOnce(ctx)
		}
	}
}

func (a *Agent) sweepOnce(ctx context.Context) {
	var targets []string
	seen := map[string]bool{}
	own := map[string]bool{} // every address of this PC — it must not show up as a "peer"
	for _, ip := range discovery.LocalIPv4s() {
		own[ip] = true
	}
	for _, n := range discovery.Subnets() {
		base := n.IP.To4()
		for i := 0; i < 256; i++ {
			host := fmt.Sprintf("%d.%d.%d.%d", base[0], base[1], base[2], i)
			if seen[host] || host == a.selfIP() || own[host] {
				continue
			}
			seen[host] = true
			targets = append(targets, host)
		}
	}
	sem := make(chan struct{}, 64)
	var wg sync.WaitGroup
	for _, host := range targets {
		wg.Add(1)
		sem <- struct{}{}
		go func(h string) {
			defer wg.Done()
			defer func() { <-sem }()
			a.probeHost(ctx, h)
		}(host)
	}
	wg.Wait()
	a.Lg.Info("scan", "network scan done: %d hosts probed", len(targets))
}

// probeHost tries 445 (is it a file server?) and the agent port.
func (a *Agent) probeHost(ctx context.Context, host string) {
	smb := smbprobe.Probe(ctx, net.JoinHostPort(host, "445"), 1200*time.Millisecond)

	agentAddr := ""
	if a.hasAgentPort(ctx, host) {
		agentAddr = net.JoinHostPort(host, fmt.Sprint(a.Cfg.AgentPort))
	}
	if !smb.Reachable && agentAddr == "" {
		return // completely silent host — don't clutter the map
	}

	a.upsertMachine(host, func(m *MachineState) {
		if !m.IsSelf {
			m.SMB = &smb
			m.Reachability = smb.Class
		}
		if agentAddr != "" {
			m.HasAgent = true
			m.AgentAddr = agentAddr
			if m.Name == "" {
				m.Name = host
			}
		}
	})
}

func (a *Agent) hasAgentPort(ctx context.Context, host string) bool {
	d := net.Dialer{Timeout: 600 * time.Millisecond}
	c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, fmt.Sprint(a.Cfg.AgentPort)))
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

// ScanNow runs an immediate subnet sweep (POST /api/scan).
func (a *Agent) ScanNow(ctx context.Context) {
	go func() {
		sweepCtx, cancel := context.WithTimeout(ctx, 90*time.Second)
		defer cancel()
		a.sweepOnce(sweepCtx)
	}()
}

// heartbeatLoop pings configured peers; missing ones are marked offline.
func (a *Agent) heartbeatLoop(ctx context.Context) {
	t := time.NewTicker(20 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			for _, p := range a.Cfg.SnapshotPeers() {
				if p.IP == "" {
					continue
				}
				hbCtx, cancel := context.WithTimeout(ctx, 6*time.Second)
				cl, err := a.callPeer(hbCtx, p.IP, portOr(p.Addr, a.Cfg.AgentPort))
				if err != nil {
					a.markOffline(p.IP)
					a.dropPeer(p.IP)
					cancel()
					continue
				}
				var out map[string]any
				if err := cl.Call(hbCtx, "ping", nil, &out); err != nil {
					a.markOffline(p.IP)
					a.dropPeer(p.IP)
					a.maybePair(p.IP)
				} else {
					a.upsertMachine(p.IP, func(m *MachineState) {
						m.Online = true
						m.HasAgent = true
						m.Watching = true
						if n, ok := out["name"].(string); ok && n != "" {
							m.Name = n
						}
						if v, ok := out["version"].(string); ok {
							m.Version = v
						}
					})
					a.maybeUpdateFrom(p.IP, out, cl)
					a.onPeerPing(p.IP, fmt.Sprint(out["name"]), out)
				}
				cancel()
			}
		}
	}
}

func (a *Agent) markOffline(ip string) {
	a.mu.Lock()
	m, ok := a.machines[ip]
	if ok {
		m.Online = false
	}
	a.mu.Unlock()
	if ok {
		a.Bus.Publish("machine", *m)
	}
}

func portOr(addr string, def int) string {
	if addr != "" {
		if _, p, err := net.SplitHostPort(addr); err == nil {
			return p
		}
	}
	return fmt.Sprint(def)
}

// portFor resolves the remote agent port for a peer: prefer the port stored
// with the configured peer (peers can live on non-default ports), else the
// local default.
func (a *Agent) portFor(ip string) string {
	for _, p := range a.Cfg.SnapshotPeers() {
		if p.IP == ip && p.Addr != "" {
			if _, port, err := net.SplitHostPort(p.Addr); err == nil {
				return port
			}
		}
	}
	if m := a.machineByIP(ip); m != nil && m.AgentAddr != "" {
		if _, port, err := net.SplitHostPort(m.AgentAddr); err == nil {
			return port
		}
	}
	return fmt.Sprint(a.Cfg.AgentPort)
}

func (a *Agent) machineByIP(ip string) *MachineState {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.machines[ip]
}
