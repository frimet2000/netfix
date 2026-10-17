package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadCreatesAndPersists(t *testing.T) {
	p := filepath.Join(t.TempDir(), "sub", "config.json")
	c, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.NodeID) != 32 || c.NodeName == "" {
		t.Fatalf("identity not generated: %+v", c)
	}
	if c.AgentPort != DefaultAgentPort || c.DiscPort != DefaultDiscPort || c.UIPort != DefaultUIPort {
		t.Fatalf("default ports wrong: %d %d %d", c.AgentPort, c.DiscPort, c.UIPort)
	}
	if !c.AutoFix || !c.ScanSubnet {
		t.Fatal("AutoFix/ScanSubnet must default on")
	}
	c.Key = "abc"
	c.AddPeer(Peer{IP: "10.0.0.2", Name: "PC2"})
	if err := c.Save(); err != nil {
		t.Fatal(err)
	}

	c2, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if c2.NodeID != c.NodeID || c2.Key != "abc" || len(c2.Peers) != 1 {
		t.Fatalf("reload lost data: %+v", c2)
	}
}

func TestAddPeerDedup(t *testing.T) {
	c, err := Load(filepath.Join(t.TempDir(), "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !c.AddPeer(Peer{IP: "10.0.0.2", Manual: true}) {
		t.Fatal("first add must be new")
	}
	if c.AddPeer(Peer{IP: "10.0.0.2", Name: "PC2", ID: "n2", Addr: "10.0.0.2:47654"}) {
		t.Fatal("same IP must update, not add")
	}
	if c.AddPeer(Peer{IP: "10.0.0.9", ID: "n2"}) {
		t.Fatal("same ID must update, not add")
	}
	ps := c.SnapshotPeers()
	if len(ps) != 1 || ps[0].Name != "PC2" || !ps[0].Manual || ps[0].ID != "n2" {
		t.Fatalf("merge wrong: %+v", ps)
	}
}

func TestAddPeerFollowsNewAddress(t *testing.T) {
	c, err := Load(filepath.Join(t.TempDir(), "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	c.AddPeer(Peer{ID: "n1", IP: "169.254.238.48", Addr: "169.254.238.48:47654", Name: "home"})
	if c.AddPeer(Peer{ID: "n1", IP: "192.168.0.114", Addr: "192.168.0.114:47654", Name: "home"}) {
		t.Fatal("same ID must update, not add")
	}
	ps := c.SnapshotPeers()
	if len(ps) != 1 || ps[0].IP != "192.168.0.114" || ps[0].Addr != "192.168.0.114:47654" {
		t.Fatalf("peer did not follow its new address: %+v", ps)
	}
}

// Regression: an unreadable config used to be replaced by a brand-new one,
// silently losing the node ID, pairing key and sharing account.
func TestLoadNeverOverwritesUnreadableConfig(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "config.json")
	if err := os.Mkdir(p, 0o755); err != nil { // a directory: ReadFile fails, not "not exist"
		t.Fatal(err)
	}
	if _, err := Load(p); err == nil {
		t.Fatal("Load must fail on an unreadable config without a backup")
	}
	if fi, err := os.Stat(p); err != nil || !fi.IsDir() {
		t.Fatal("unreadable config must be left untouched")
	}
}

func TestLoadFallsBackToBackup(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.json")
	c, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	c.Key = "secret-key"
	if err := c.Save(); err != nil {
		t.Fatal(err)
	}
	id := c.NodeID
	if err := os.WriteFile(p, []byte("{broken"), 0o644); err != nil { // damage the main file
		t.Fatal(err)
	}
	c2, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if c2.NodeID != id || c2.Key != "secret-key" {
		t.Fatalf("backup not used: %+v", c2)
	}
}
