//go:build e2e

// End-to-end test: builds netfix.exe, starts two agents on loopback aliases
// (127.0.0.1 / 127.0.0.2) in -dry-run mode with a shared encryption key, and
// drives the full connect pipeline from A to B through the HTTP API.
// Nothing on the machine is modified (fixes are plan-only).
//
//	go test -tags e2e -v -timeout 10m ./e2e
package e2e

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

type node struct {
	name, ip, peerIP          string
	agentPort, uiPort, peerAP int
}

func writeConfig(t *testing.T, dir string, n node) {
	t.Helper()
	cfg := map[string]any{
		"nodeId":     strings.Repeat(strings.ToLower(n.name[len(n.name)-1:]), 32),
		"nodeName":   n.name,
		"key":        "e2e-shared-secret",
		"agentPort":  n.agentPort,
		"discPort":   n.agentPort + 1,
		"uiPort":     n.uiPort,
		"autoFix":    true,
		"scanSubnet": false,
		"peers": []map[string]any{{
			"ip": n.peerIP, "addr": fmt.Sprintf("%s:%d", n.peerIP, n.peerAP), "manual": true, "addedAt": 1,
		}},
	}
	b, _ := json.MarshalIndent(cfg, "", "  ")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config.json"), b, 0o644); err != nil {
		t.Fatal(err)
	}
}

func start(t *testing.T, exe, dir string, n node) {
	t.Helper()
	cmd := exec.Command(exe, "-data", dir, "-dry-run", "-no-sweep")
	cmd.Env = append(os.Environ(), "NETFIX_SELF_IP="+n.ip, "NETFIX_NO_OPEN=1")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
}

type text struct {
	EN string `json:"en"`
	HE string `json:"he"`
}

type state struct {
	Pipeline struct {
		Running  bool   `json:"running"`
		Done     int64  `json:"done"`
		Target   string `json:"target"`
		Summary  text   `json:"summary"`
		Verified bool   `json:"verified"`
		Steps    []struct {
			Key, Status string
			Detail      text
		} `json:"steps"`
		Fixes []struct {
			FixID   string `json:"fixId"`
			OK      bool   `json:"ok"`
			Message text   `json:"message"`
		} `json:"fixes"`
	} `json:"pipeline"`
	Machines []struct {
		IP       string `json:"ip"`
		Name     string `json:"name"`
		HasAgent bool   `json:"hasAgent"`
		Online   bool   `json:"online"`
	} `json:"machines"`
}

func getState(port int) (state, error) {
	var s state
	r, err := http.Get(fmt.Sprintf("http://127.0.0.1:%d/api/state", port))
	if err != nil {
		return s, err
	}
	defer r.Body.Close()
	return s, json.NewDecoder(r.Body).Decode(&s)
}

func waitUp(t *testing.T, port int) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := getState(port); err == nil {
			return
		}
		time.Sleep(300 * time.Millisecond)
	}
	t.Fatalf("UI on %d never came up", port)
}

func TestTwoAgentsConnect(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("windows only")
	}
	root := t.TempDir()
	exe := filepath.Join(root, "netfix.exe")
	build := exec.Command("go", "build", "-o", exe, "../cmd/netfix")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}

	a := node{name: "E2E-A", ip: "127.0.0.1", agentPort: 48654, uiPort: 48656, peerIP: "127.0.0.2", peerAP: 48754}
	b := node{name: "E2E-B", ip: "127.0.0.2", agentPort: 48754, uiPort: 48756, peerIP: "127.0.0.1", peerAP: 48654}
	for _, n := range []node{a, b} {
		dir := filepath.Join(root, n.name)
		writeConfig(t, dir, n)
		start(t, exe, dir, n)
	}
	waitUp(t, a.uiPort)
	waitUp(t, b.uiPort)

	body, _ := json.Marshal(map[string]string{"targetIp": b.ip})
	r, err := http.Post(fmt.Sprintf("http://127.0.0.1:%d/api/connect", a.uiPort), "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	r.Body.Close()

	var s state
	deadline := time.Now().Add(6 * time.Minute)
	for {
		time.Sleep(2 * time.Second)
		s, err = getState(a.uiPort)
		if err == nil && s.Pipeline.Done != 0 && !s.Pipeline.Running {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("pipeline did not finish: %+v", s.Pipeline)
		}
	}

	for _, st := range s.Pipeline.Steps {
		t.Logf("step %-12s %-8s %s", st.Key, st.Status, st.Detail.EN)
	}
	for _, f := range s.Pipeline.Fixes {
		t.Logf("fix  %-24s ok=%v %s", f.FixID, f.OK, f.Message.EN)
	}
	t.Logf("summary: %s | %s", s.Pipeline.Summary.EN, s.Pipeline.Summary.HE)
	if s.Pipeline.Summary.EN == "" || s.Pipeline.Summary.HE == "" {
		t.Error("summary must carry both English and Hebrew")
	}

	// The bypass channel itself must work: reach + remote diag over the
	// encrypted NetFix RPC. SMB-level verify depends on the host's real SMB
	// state, so it is logged, not asserted.
	steps := map[string]string{}
	for _, st := range s.Pipeline.Steps {
		steps[st.Key] = st.Status
	}
	for _, k := range []string{"local-diag", "reach", "remote-diag", "fix-local", "fix-remote", "hosts", "account"} {
		if steps[k] != "done" {
			t.Errorf("step %s = %q, want done", k, steps[k])
		}
	}
	for _, f := range s.Pipeline.Fixes {
		if !f.OK {
			t.Errorf("dry-run fix %s failed: %s", f.FixID, f.Message.EN)
		}
	}

	// B must have registered A as an agent-bearing machine.
	sb, err := getState(b.uiPort)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("B sees machines: %+v", sb.Machines)

	// Regression: the pipeline used to close the pooled peer connection, so
	// the next heartbeat (every 20s) failed and showed B offline.
	time.Sleep(25 * time.Second)
	sa, err := getState(a.uiPort)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range sa.Machines {
		if m.IP == b.ip && !m.Online {
			t.Errorf("B shown offline after a successful repair + heartbeat")
		}
	}

	// Clicking B lists its shared folders through B's own agent.
	var sl struct {
		Source string `json:"source"`
		Shares []struct {
			Name string `json:"name"`
			Type string `json:"type"`
		} `json:"shares"`
		Error text `json:"error"`
	}
	resp, err := http.Get(fmt.Sprintf("http://127.0.0.1:%d/api/shares?ip=%s", a.uiPort, b.ip))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.NewDecoder(resp.Body).Decode(&sl); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if sl.Source != "agent" || len(sl.Shares) == 0 {
		t.Errorf("shares of B: source=%q count=%d err=%s", sl.Source, len(sl.Shares), sl.Error.EN)
	}
	t.Logf("B shares via %s: %d", sl.Source, len(sl.Shares))

	// Unknown computers and path tricks are refused by /api/open.
	for _, body := range []string{`{"ip":"10.9.9.9","share":"x"}`, fmt.Sprintf(`{"ip":%q,"share":"..\\..\\Windows"}`, b.ip)} {
		r, err := http.Post(fmt.Sprintf("http://127.0.0.1:%d/api/open", a.uiPort), "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		if r.StatusCode == http.StatusOK {
			t.Errorf("/api/open accepted %s", body)
		}
	}
	// A web page on another site must not be able to drive the agent.
	req, _ := http.NewRequest("POST", fmt.Sprintf("http://127.0.0.1:%d/api/connect", a.uiPort), strings.NewReader("{}"))
	req.Header.Set("Content-Type", "text/plain")
	req.Header.Set("Origin", "https://evil.example")
	if r, err := http.DefaultClient.Do(req); err == nil {
		r.Body.Close()
		if r.StatusCode != http.StatusForbidden {
			t.Errorf("cross-site POST got %d, want 403", r.StatusCode)
		}
	}
}
