// Package config loads and persists the agent configuration.
package config

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
)

func randomID(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// Defaults shared by every installation.
const (
	DefaultAgentPort = 47654 // custom TCP channel between agents ("bypass" transport)
	DefaultDiscPort  = 47655 // UDP announce/broadcast discovery
	DefaultUIPort    = 47656 // local web UI (127.0.0.1 only)
)

// Version is MAJOR.MINOR. build.ps1 stamps it from version.json via
// -ldflags "-X netfix/internal/config.Version=1.3"; plain `go build` = 1.0.
var Version = "1.0"

type Peer struct {
	ID      string `json:"id"`
	Addr    string `json:"addr"` // ip:agentPort
	Name    string `json:"name"` // remote computer name
	IP      string `json:"ip"`
	Manual  bool   `json:"manual"` // added by the operator, never auto-pruned
	AddedAt int64  `json:"addedAt"`
}

type Config struct {
	mu         sync.Mutex `json:"-"`
	Path       string     `json:"-"`
	NodeID     string     `json:"nodeId"`
	NodeName   string     `json:"nodeName"`
	Key        string     `json:"key"` // shared pairing secret (install /KEY=...)
	AgentPort  int        `json:"agentPort"`
	DiscPort   int        `json:"discPort"`
	UIPort     int        `json:"uiPort"`
	Peers      []Peer     `json:"peers"`
	AutoFix    bool       `json:"autoFix"`    // fully automatic repair (default on)
	ScanSubnet bool       `json:"scanSubnet"` // sweep the local /24 for SMB hosts
	// SharePassword is the NetFixShare account password, identical on every
	// paired computer ("" = no sharing account). The data folder is
	// restricted to SYSTEM and Administrators.
	SharePassword string `json:"sharePassword,omitempty"`
}

// DefaultDataDir is %ProgramData%\NetFix on Windows, ./data elsewhere (dev).
func DefaultDataDir() string {
	if base := os.Getenv("ProgramData"); base != "" {
		return filepath.Join(base, "NetFix")
	}
	return "data"
}

// Load reads the config, creating it with fresh identity on first run.
func Load(path string) (*Config, error) {
	c := &Config{
		Path:       path,
		NodeID:     "",
		AgentPort:  DefaultAgentPort,
		DiscPort:   DefaultDiscPort,
		UIPort:     DefaultUIPort,
		Peers:      []Peer{},
		AutoFix:    true,
		ScanSubnet: true,
	}
	// Only a config that truly does not exist may be created fresh. Any
	// other failure (permissions, a locked or damaged file) must never be
	// "solved" by generating a new identity — that silently drops the
	// pairing key and the sharing account. Fall back to the backup instead.
	b, err := os.ReadFile(path)
	if err == nil && json.Unmarshal(b, c) != nil {
		err = fmt.Errorf("config %s is damaged", path)
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		bb, berr := os.ReadFile(path + ".bak")
		if berr != nil || json.Unmarshal(bb, c) != nil {
			return nil, fmt.Errorf("cannot read %s (and no usable backup): %w", path, err)
		}
	}
	c.Path = path
	if c.NodeID == "" {
		id, err := randomID(16)
		if err != nil {
			return nil, err
		}
		c.NodeID = id
	}
	if c.AgentPort == 0 {
		c.AgentPort = DefaultAgentPort
	}
	if c.DiscPort == 0 {
		c.DiscPort = DefaultDiscPort
	}
	if c.UIPort == 0 {
		c.UIPort = DefaultUIPort
	}
	if c.Peers == nil {
		c.Peers = []Peer{}
	}
	if c.NodeName == "" {
		if h, err := os.Hostname(); err == nil {
			c.NodeName = h
		} else {
			c.NodeName = "WORKSTATION"
		}
	}
	return c, c.Save()
}

func (c *Config) Save() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(c.Path), 0o755); err != nil {
		return err
	}
	tmp := c.Path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp, c.Path); err != nil {
		return err
	}
	// Keep a second copy: Load falls back to it if the main file is
	// unreadable or damaged.
	_ = os.WriteFile(c.Path+".bak", b, 0o644)
	return nil
}

// AddPeer inserts or refreshes a peer; returns true when it was new.
func (c *Config) AddPeer(p Peer) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	for i := range c.Peers {
		if c.Peers[i].IP == p.IP || (p.ID != "" && c.Peers[i].ID == p.ID) {
			// Same computer at a new address (DHCP, or an earlier wrong
			// self-address): follow it, or the heartbeat keeps dialling the
			// old one forever.
			if p.IP != "" {
				c.Peers[i].IP = p.IP
			}
			if p.Name != "" {
				c.Peers[i].Name = p.Name
			}
			if p.Addr != "" {
				c.Peers[i].Addr = p.Addr
			}
			if p.ID != "" {
				c.Peers[i].ID = p.ID
			}
			c.Peers[i].Manual = c.Peers[i].Manual || p.Manual
			return false
		}
	}
	c.Peers = append(c.Peers, p)
	return true
}

// Snapshot returns a copy of the peers slice for safe iteration.
func (c *Config) SnapshotPeers() []Peer {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]Peer, len(c.Peers))
	copy(out, c.Peers)
	return out
}
