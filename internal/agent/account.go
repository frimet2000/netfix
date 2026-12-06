package agent

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"netfix/internal/account"
	"netfix/internal/config"
	"netfix/internal/discovery"
	"netfix/internal/i18n"
	"netfix/internal/peer"
	"netfix/internal/shares"
)

// accountState is the agent's bookkeeping for pairing and the sharing
// account; one mutex serialises setup/remove/sync.
type accountState struct {
	mu        sync.Mutex // serialises setup / remove / apply
	mu2       sync.Mutex // guards peerFP and pairTried (cheap, never held long)
	srv       *peer.Server
	disc      *discovery.Service
	peerFP    map[string]string    // ip → account fingerprint the peer reported
	pairTried map[string]time.Time // ip → last automatic pairing attempt
	credsSig  string               // what was last stored in Credential Manager
	lastErr   i18n.Text
}

// AccountMachine is one row of the sharing-account status.
type AccountMachine struct {
	IP       string `json:"ip"`
	Name     string `json:"name"`
	IsSelf   bool   `json:"isSelf"`
	HasAgent bool   `json:"hasAgent"`
	OK       bool   `json:"ok"` // has the current account
}

// AccountStatus is what GET /api/account returns.
type AccountStatus struct {
	Configured bool             `json:"configured"`
	User       string           `json:"user"`
	Paired     bool             `json:"paired"`
	Machines   []AccountMachine `json:"machines"`
	Error      i18n.Text        `json:"error"`
}

func (a *Agent) paired() bool { return a.Cfg.Key != "" }

func (a *Agent) shareFP() string { return account.Fingerprint(a.Cfg.SharePassword) }

// applyKey switches this agent's channel to the configured key: the server
// starts requiring it, discovery announces "paired", pooled connections
// (made with the old key) are dropped and re-dialled.
func (a *Agent) applyKey() {
	key := peer.DeriveKey(a.Cfg.Key, "", "")
	if a.acct.srv != nil {
		a.acct.srv.SetKey(key)
	}
	if a.acct.disc != nil {
		a.acct.disc.UpdateSelf(func(an *discovery.Announce) { an.Paired = a.Cfg.Key != "" })
	}
	a.dropAllPeers()
}

func (a *Agent) dropAllPeers() {
	a.mu.Lock()
	for ip, cl := range a.peers {
		cl.Close()
		delete(a.peers, ip)
	}
	a.mu.Unlock()
}

func newKey() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(b), nil
}

// ---- RPC handlers (called from handleRPC) ----

// rpcPairSet adopts a channel key offered by a peer — only while this agent
// is still unpaired (trust on first use). A paired agent never changes key
// on request.
func (a *Agent) rpcPairSet(params json.RawMessage) (any, error) {
	var p struct {
		Key string `json:"key"`
	}
	if err := json.Unmarshal(params, &p); err != nil {
		return nil, err
	}
	if b, err := base64.StdEncoding.DecodeString(p.Key); err != nil || len(b) < 16 {
		return nil, errors.New("invalid key")
	}
	if a.Cfg.Key == p.Key {
		return map[string]bool{"paired": true}, nil
	}
	if a.Cfg.Key != "" {
		return nil, errors.New("already paired with a different key")
	}
	a.Cfg.Key = p.Key
	if err := a.Cfg.Save(); err != nil {
		return nil, err
	}
	a.Lg.Info("account", "paired: NetFix channel is now encrypted")
	// Switch after this (still unencrypted) reply has gone out.
	go func() { time.Sleep(time.Second); a.applyKey() }()
	return map[string]bool{"paired": true}, nil
}

// rpcAccountApply installs the sharing account pushed by a peer. Only over
// an encrypted channel: an unpaired agent refuses, so nobody on the LAN can
// create accounts here.
func (a *Agent) rpcAccountApply(ctx context.Context, params json.RawMessage) (any, error) {
	if !a.paired() {
		return nil, errors.New("refused: channel not encrypted (not paired)")
	}
	var p struct {
		Password string `json:"password"`
	}
	if err := json.Unmarshal(params, &p); err != nil {
		return nil, err
	}
	if !account.ValidPassword(p.Password) {
		return nil, errors.New("invalid password")
	}
	a.acct.mu.Lock()
	defer a.acct.mu.Unlock()
	if err := account.Ensure(ctx, p.Password, a.Lg); err != nil {
		return nil, err
	}
	a.Cfg.SharePassword = p.Password
	a.acct.mu2.Lock()
	a.acct.credsSig = ""
	a.acct.mu2.Unlock()
	if err := a.Cfg.Save(); err != nil {
		return nil, err
	}
	go a.syncCredentials()
	return map[string]string{"fingerprint": a.shareFP()}, nil
}

func (a *Agent) rpcAccountRemove(ctx context.Context) (any, error) {
	if !a.paired() {
		return nil, errors.New("refused: channel not encrypted (not paired)")
	}
	a.acct.mu.Lock()
	defer a.acct.mu.Unlock()
	return nil, a.removeLocal(ctx)
}

// ---- operator actions (UI) ----

// SetupAccount pairs every reachable NetFix computer (if needed), creates
// the sharing account on all of them and stores the logins for the user.
func (a *Agent) SetupAccount(ctx context.Context) AccountStatus {
	a.acct.mu.Lock()
	err := a.setupLocked(ctx)
	if err != nil {
		a.acct.lastErr = i18n.Raw(err.Error())
		a.Lg.Warn("account", "sharing account setup: %v", err)
	} else {
		a.acct.lastErr = i18n.Text{}
	}
	a.acct.mu.Unlock()
	a.syncCredentials()
	return a.AccountStatus()
}

func (a *Agent) setupLocked(ctx context.Context) error {
	peers := a.agentPeers()

	// 1. Encrypt the channel first: never send a password in clear text.
	if !a.paired() {
		key, err := newKey()
		if err != nil {
			return err
		}
		pairedN := 0
		for _, m := range peers {
			if err := a.pairPeer(ctx, m.IP, key); err != nil {
				a.Lg.Warn("account", "pairing %s (%s): %v — it will be paired automatically once it runs NetFix 1.3+", m.Name, m.IP, err)
			} else {
				pairedN++
			}
		}
		a.Cfg.Key = key
		if err := a.Cfg.Save(); err != nil {
			return err
		}
		a.applyKey()
		a.Lg.Info("account", "NetFix channel is now encrypted (%d of %d computers paired so far)", pairedN, len(peers))
		time.Sleep(1500 * time.Millisecond) // peers switch keys after replying
	}

	// 2. One password for everyone.
	if a.Cfg.SharePassword == "" {
		pw, err := account.NewPassword()
		if err != nil {
			return err
		}
		a.Cfg.SharePassword = pw
		if err := a.Cfg.Save(); err != nil {
			return err
		}
	}

	// 3. Here, then every peer.
	if err := account.Ensure(ctx, a.Cfg.SharePassword, a.Lg); err != nil {
		return err
	}
	a.acct.mu2.Lock()
	a.acct.credsSig = ""
	a.acct.mu2.Unlock()
	for _, m := range peers {
		a.pushAccount(ctx, m.IP, m.Name)
	}
	return nil
}

// RepairAccount is the sharing-account step of a repair run: the first
// repair creates the account on every NetFix computer (pairing the channel
// first, as SetupAccount does); later repairs re-apply it here and on the
// target, in case a Windows update removed the user or its share grants.
// ok reports whether the target now has the current account.
func (a *Agent) RepairAccount(ctx context.Context, targetIP string, reached bool) (ok bool, detail i18n.Text) {
	a.acct.mu.Lock()
	err := a.repairAccountLocked(ctx, targetIP, reached)
	if err != nil {
		a.acct.lastErr = i18n.Raw(err.Error())
		a.Lg.Warn("account", "sharing account during repair: %v", err)
	} else {
		a.acct.lastErr = i18n.Text{}
	}
	a.acct.mu.Unlock()
	a.syncCredentials()

	fp := a.shareFP()
	switch {
	case err != nil:
		return false, i18n.Raw(err.Error())
	case fp != "" && a.acct.fpOf(targetIP) == fp:
		return true, i18n.T("Sharing account ready on both computers — folders open without a password",
			"חשבון השיתוף מוכן בשני המחשבים — התיקיות נפתחות בלי סיסמה")
	case !reached:
		return false, i18n.T("Ready here; the other computer gets it once the NetFix channel is back",
			"מוכן כאן; המחשב השני יקבל אותו כשערוץ התקשור יחזור")
	default:
		return false, i18n.T("Ready here; the other computer did not accept it (does it run an older NetFix?)",
			"מוכן כאן; המחשב השני לא קיבל אותו (אולי מותקנת בו גרסה ישנה של NetFix?)")
	}
}

func (a *Agent) repairAccountLocked(ctx context.Context, targetIP string, reached bool) error {
	if a.Cfg.SharePassword == "" {
		// First time: pair, create the password, apply here and on every peer.
		return a.setupLocked(ctx)
	}
	if err := account.Ensure(ctx, a.Cfg.SharePassword, a.Lg); err != nil {
		return err
	}
	a.acct.mu2.Lock()
	a.acct.credsSig = ""
	a.acct.mu2.Unlock()
	if !reached {
		return nil
	}
	if a.acct.fpOf(targetIP) != a.shareFP() {
		// A computer installed after the account was made may still be
		// unpaired; offering our key is refused harmlessly when it is not.
		if err := a.pairPeer(ctx, targetIP, a.Cfg.Key); err == nil {
			time.Sleep(1500 * time.Millisecond) // the peer switches keys after replying
		}
	}
	a.pushAccount(ctx, targetIP, a.machineName(targetIP))
	return nil
}

func (a *Agent) machineName(ip string) string {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if m, ok := a.machines[ip]; ok && m.Name != "" {
		return m.Name
	}
	return ip
}

// RemoveAccount deletes the sharing account everywhere (pairing stays).
func (a *Agent) RemoveAccount(ctx context.Context) AccountStatus {
	a.acct.mu.Lock()
	for _, m := range a.agentPeers() {
		cctx, cancel := context.WithTimeout(ctx, 60*time.Second)
		if cl, err := a.callPeer(cctx, m.IP, a.portFor(m.IP)); err == nil {
			if err := cl.Call(cctx, "account.remove", nil, nil); err != nil {
				a.Lg.Warn("account", "remove on %s: %v", m.IP, err)
			}
		}
		cancel()
	}
	if err := a.removeLocal(ctx); err != nil {
		a.acct.lastErr = i18n.Raw(err.Error())
	} else {
		a.acct.lastErr = i18n.Text{}
	}
	a.acct.mu.Unlock()
	return a.AccountStatus()
}

func (a *Agent) removeLocal(ctx context.Context) error {
	if err := account.Remove(ctx, a.Lg); err != nil {
		return err
	}
	account.DeleteCredentials(a.credentialHosts(), a.Lg)
	a.Cfg.SharePassword = ""
	a.acct.mu2Reset()
	return a.Cfg.Save()
}

// SharePassword reveals the password for typing it on a device without
// NetFix (phone, TV, NAS). Local UI only.
func (a *Agent) SharePassword() string { return a.Cfg.SharePassword }

// AccountStatus reports where the sharing account is in place.
func (a *Agent) AccountStatus() AccountStatus {
	st := AccountStatus{
		Configured: a.Cfg.SharePassword != "",
		User:       account.User,
		Paired:     a.paired(),
		Machines:   []AccountMachine{},
		Error:      a.acct.lastErr,
	}
	fp := a.shareFP()
	a.mu.RLock()
	for ip, m := range a.machines {
		row := AccountMachine{IP: ip, Name: m.Name, IsSelf: m.IsSelf, HasAgent: m.HasAgent || m.IsSelf}
		if m.IsSelf {
			row.OK = st.Configured
		} else if fp != "" {
			row.OK = a.acct.fpOf(ip) == fp
		}
		st.Machines = append(st.Machines, row)
	}
	a.mu.RUnlock()
	sort.Slice(st.Machines, func(i, j int) bool {
		if st.Machines[i].IsSelf != st.Machines[j].IsSelf {
			return st.Machines[i].IsSelf
		}
		return st.Machines[i].IP < st.Machines[j].IP
	})
	return st
}

// ---- helpers ----

func (a *Agent) agentPeers() []MachineState {
	var out []MachineState
	a.mu.RLock()
	for _, m := range a.machines {
		if !m.IsSelf && m.HasAgent {
			out = append(out, *m)
		}
	}
	a.mu.RUnlock()
	return out
}

// pairPeer offers key to an unpaired peer over a plain (unencrypted)
// connection — the only moment the channel is not yet encrypted.
func (a *Agent) pairPeer(ctx context.Context, ip, key string) error {
	cctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	cl, err := peer.Dial(cctx, net.JoinHostPort(ip, a.portFor(ip)), nil, peer.Hello{
		Kind: "hello", NodeID: a.Cfg.NodeID, Name: a.Cfg.NodeName,
		IP: a.selfIP(), AgentPort: a.Cfg.AgentPort, Version: config.Version,
	}, a.Lg)
	if err != nil {
		return err
	}
	defer cl.Close()
	return cl.Call(cctx, "pair.set", map[string]string{"key": key}, nil)
}

// maybePair pairs a peer that announced itself as unpaired, at most once a
// minute per address — new installs join the encrypted channel by themselves.
func (a *Agent) maybePair(ip string) {
	if !a.paired() || ip == a.selfIP() {
		return
	}
	a.acct.mu2.Lock()
	if time.Since(a.acct.pairTried[ip]) < time.Minute {
		a.acct.mu2.Unlock()
		return
	}
	a.acct.pairTried[ip] = time.Now()
	a.acct.mu2.Unlock()
	go func() {
		if err := a.pairPeer(context.Background(), ip, a.Cfg.Key); err == nil {
			a.Lg.Info("account", "paired new computer %s", ip)
		}
	}()
}

// pushAccount sends the account to one peer (encrypted channel only).
func (a *Agent) pushAccount(ctx context.Context, ip, name string) {
	if !a.paired() || a.Cfg.SharePassword == "" {
		return
	}
	cctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	cl, err := a.callPeer(cctx, ip, a.portFor(ip))
	if err != nil {
		a.Lg.Warn("account", "reach %s for the sharing account: %v", ip, err)
		return
	}
	var out struct {
		Fingerprint string `json:"fingerprint"`
	}
	if err := cl.Call(cctx, "account.apply", map[string]string{"password": a.Cfg.SharePassword}, &out); err != nil {
		a.Lg.Warn("account", "sharing account on %s (%s): %v", name, ip, err)
		a.dropPeer(ip)
		return
	}
	a.acct.mu2SetFP(ip, out.Fingerprint)
	a.Lg.Info("account", "sharing account ready on %s (%s)", name, ip)
}

// onPeerPing records a peer's account fingerprint from its heartbeat and
// brings it up to date if it lacks the current account.
func (a *Agent) onPeerPing(ip, name string, ping map[string]any) {
	fp, _ := ping["account"].(string)
	changed := a.acct.mu2SetFP(ip, fp)
	mine := a.shareFP()
	if mine != "" && fp != mine {
		go func() {
			a.acct.mu.Lock()
			defer a.acct.mu.Unlock()
			a.pushAccount(context.Background(), ip, name)
		}()
	}
	if changed {
		go a.syncCredentials()
	}
}

// credentialHosts lists every \\host the user may open on peers.
func (a *Agent) credentialHosts() []string {
	var hosts []string
	a.mu.RLock()
	for ip, m := range a.machines {
		if m.IsSelf {
			continue
		}
		hosts = append(hosts, ip)
		if m.Name != "" && !strings.EqualFold(m.Name, ip) {
			hosts = append(hosts, m.Name)
		}
	}
	a.mu.RUnlock()
	return hosts
}

// syncCredentials stores NetFixShare's login for every peer that has the
// current account, in the Credential Manager of whoever is signed in here.
// Repeats cheaply: it only runs cmdkey when something changed.
func (a *Agent) syncCredentials() {
	pw := a.Cfg.SharePassword
	if pw == "" {
		return
	}
	fp := account.Fingerprint(pw)
	var targets []account.Target
	a.mu.RLock()
	for ip, m := range a.machines {
		if m.IsSelf || m.Name == "" || a.acct.fpOf(ip) != fp {
			continue
		}
		targets = append(targets, account.Target{Host: ip, Computer: m.Name}, account.Target{Host: m.Name, Computer: m.Name})
	}
	a.mu.RUnlock()
	if len(targets) == 0 {
		return
	}
	sort.Slice(targets, func(i, j int) bool { return targets[i].Host < targets[j].Host })
	sig := fmt.Sprintf("%s|%d|%v", fp, shares.ConsoleSession(), targets)
	a.acct.mu2.Lock()
	same := sig == a.acct.credsSig
	a.acct.mu2.Unlock()
	if same {
		return
	}
	n, err := account.StoreCredentials(targets, pw, a.Lg)
	if errors.Is(err, shares.ErrNoUser) {
		return // nobody signed in yet; try again later
	}
	if err != nil {
		a.Lg.Warn("account", "storing sharing credentials: %v", err)
		return
	}
	a.acct.mu2.Lock()
	a.acct.credsSig = sig
	a.acct.mu2.Unlock()
	a.Lg.Info("account", "sharing login saved for %d addresses — folders open without a password", n)
}

// accountLoop re-applies share grants (new shares) and credentials (new
// sign-in, new peers) every few minutes.
func (a *Agent) accountLoop(ctx context.Context) {
	t := time.NewTicker(5 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if a.Cfg.SharePassword == "" {
				continue
			}
			gctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
			_ = account.Grant(gctx, a.Lg)
			cancel()
			a.syncCredentials()
		}
	}
}

// mu2SetFP stores a peer's fingerprint; reports whether it changed.
func (s *accountState) mu2SetFP(ip, fp string) bool {
	s.mu2.Lock()
	defer s.mu2.Unlock()
	if s.peerFP[ip] == fp {
		return false
	}
	s.peerFP[ip] = fp
	return true
}

func (s *accountState) mu2Reset() {
	s.mu2.Lock()
	s.peerFP = map[string]string{}
	s.credsSig = ""
	s.mu2.Unlock()
}

func (s *accountState) fpOf(ip string) string {
	s.mu2.Lock()
	defer s.mu2.Unlock()
	return s.peerFP[ip]
}
