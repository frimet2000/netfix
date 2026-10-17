//go:build e2e

package e2e

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type acctStatus struct {
	Configured bool `json:"configured"`
	Paired     bool `json:"paired"`
	Machines   []struct {
		IP string `json:"ip"`
		OK bool   `json:"ok"`
	} `json:"machines"`
	Error text `json:"error"`
}

func acctCall(t *testing.T, port int, method, path string) acctStatus {
	t.Helper()
	var r *http.Response
	var err error
	url := fmt.Sprintf("http://127.0.0.1:%d%s", port, path)
	if method == "POST" {
		r, err = http.Post(url, "application/json", strings.NewReader("{}"))
	} else {
		r, err = http.Get(url)
	}
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	var s acctStatus
	if err := json.NewDecoder(r.Body).Decode(&s); err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	return s
}

func readCfg(t *testing.T, dir string) map[string]any {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	return m
}

// Two fresh, unpaired agents: one "Create sharing account" click on A must
// encrypt the channel on both, give both the same account, and Remove must
// clear it everywhere. Dry-run: no Windows user is really created.
func TestSharingAccountSetup(t *testing.T) {
	root := t.TempDir()
	exe := filepath.Join(root, "netfix.exe")
	if out, err := runGo("build", "-o", exe, "../cmd/netfix"); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	a := node{name: "ACC-A", ip: "127.0.0.1", agentPort: 49054, uiPort: 49056, peerIP: "127.0.0.2", peerAP: 49154}
	b := node{name: "ACC-B", ip: "127.0.0.2", agentPort: 49154, uiPort: 49156, peerIP: "127.0.0.1", peerAP: 49054}
	for _, n := range []node{a, b} {
		dir := filepath.Join(root, n.name)
		writeConfig(t, dir, n)
		cfg := readCfg(t, dir)
		cfg["key"] = "" // start unpaired, like a fresh install
		nb, _ := json.Marshal(cfg)
		if err := os.WriteFile(filepath.Join(dir, "config.json"), nb, 0o644); err != nil {
			t.Fatal(err)
		}
		start(t, exe, dir, n)
	}
	waitUp(t, a.uiPort)
	waitUp(t, b.uiPort)

	// Wait until A's heartbeat has seen B (unencrypted channel works pre-pairing).
	deadline := time.Now().Add(60 * time.Second)
	for {
		s, err := getState(a.uiPort)
		if err == nil {
			for _, m := range s.Machines {
				if m.IP == b.ip && m.Online && m.HasAgent {
					goto ready
				}
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("A never saw B")
		}
		time.Sleep(2 * time.Second)
	}
ready:
	if st := acctCall(t, a.uiPort, "GET", "/api/account"); st.Paired || st.Configured {
		t.Fatalf("fresh agents must start unpaired/unconfigured: %+v", st)
	}

	st := acctCall(t, a.uiPort, "POST", "/api/account/setup")
	if !st.Configured || !st.Paired || st.Error.EN != "" {
		t.Fatalf("setup on A: %+v", st)
	}
	okB := false
	for _, m := range st.Machines {
		if m.IP == b.ip {
			okB = m.OK
		}
	}
	if !okB {
		t.Fatalf("B did not get the account: %+v", st)
	}
	ca, cb := readCfg(t, filepath.Join(root, a.name)), readCfg(t, filepath.Join(root, b.name))
	if ca["key"] == "" || ca["key"] != cb["key"] {
		t.Fatal("A and B must share one channel key")
	}
	if ca["sharePassword"] == nil || ca["sharePassword"] != cb["sharePassword"] {
		t.Fatal("A and B must share one account password")
	}
	if bst := acctCall(t, b.uiPort, "GET", "/api/account"); !bst.Paired || !bst.Configured {
		t.Fatalf("B's own view: %+v", bst)
	}

	// The encrypted channel keeps working: B stays online on A's next heartbeats.
	time.Sleep(25 * time.Second)
	s, _ := getState(a.uiPort)
	for _, m := range s.Machines {
		if m.IP == b.ip && !m.Online {
			t.Error("B went offline after pairing — key switch broke the channel")
		}
	}

	st = acctCall(t, a.uiPort, "POST", "/api/account/remove")
	if st.Configured {
		t.Fatalf("remove on A: %+v", st)
	}
	if bst := acctCall(t, b.uiPort, "GET", "/api/account"); bst.Configured || !bst.Paired {
		t.Fatalf("after remove B should be paired but without account: %+v", bst)
	}
}

func runGo(args ...string) ([]byte, error) {
	return exec.Command("go", args...).CombinedOutput()
}
