package agent

import (
	"path/filepath"
	"testing"

	"netfix/internal/config"
	"netfix/internal/discovery"
	"netfix/internal/event"
	"netfix/internal/log"
)

// Installing NetFix on another machine must make it join automatically: the
// first discovery announce turns it into a saved, watched peer.
func TestDiscoveredAgentJoins(t *testing.T) {
	t.Setenv("NETFIX_SELF_IP", "10.0.0.1")
	dir := t.TempDir()
	cfg, err := config.Load(filepath.Join(dir, "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	lg := log.New(dir, 50)
	defer lg.Close()
	a := New(cfg, lg, event.NewBus())

	ann := discovery.Announce{Kind: "netfix", NodeID: "n2", Name: "PC2", IP: "10.0.0.2", AgentPort: 47654}
	a.onDiscovery(discovery.PeerSeen{Msg: ann})
	a.onDiscovery(discovery.PeerSeen{Msg: ann}) // repeat announces must not duplicate

	reloaded, err := config.Load(filepath.Join(dir, "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	ps := reloaded.SnapshotPeers()
	if len(ps) != 1 || ps[0].IP != "10.0.0.2" || ps[0].Name != "PC2" || ps[0].Addr != "10.0.0.2:47654" {
		t.Fatalf("peer not persisted correctly: %+v", ps)
	}
	m := a.machineByIP("10.0.0.2")
	if m == nil || !m.Watching || !m.HasAgent {
		t.Fatalf("machine not watched: %+v", m)
	}

	a.onDiscovery(discovery.PeerSeen{Msg: discovery.Announce{Kind: "netfix", NodeID: "self", IP: "10.0.0.1"}})
	if len(a.Cfg.SnapshotPeers()) != 1 {
		t.Fatal("own announce must not be added as a peer")
	}
}
