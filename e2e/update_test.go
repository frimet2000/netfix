//go:build e2e

package e2e

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"netfix/internal/update"
)

type versionState struct {
	Version string        `json:"version"`
	Update  update.Status `json:"update"`
	Config  struct {
		NodeID string `json:"nodeId"`
	} `json:"config"`
}

func getVersion(port int) (versionState, error) {
	var s versionState
	r, err := http.Get(fmt.Sprintf("http://127.0.0.1:%d/api/state", port))
	if err != nil {
		return s, err
	}
	defer r.Body.Close()
	return s, json.NewDecoder(r.Body).Decode(&s)
}

// buildSigned builds netfix.exe at version into dir and writes its signed
// manifest next to it, the way build.ps1 does.
func buildSigned(t *testing.T, dir, version, pub string, priv ed25519.PrivateKey) string {
	t.Helper()
	exe := filepath.Join(dir, "netfix.exe")
	ld := fmt.Sprintf("-X netfix/internal/config.Version=%s -X netfix/internal/update.PublicKey=%s", version, pub)
	if out, err := exec.Command("go", "build", "-ldflags", ld, "-o", exe, "../cmd/netfix").CombinedOutput(); err != nil {
		t.Fatalf("build %s: %v\n%s", version, err, out)
	}
	data, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(update.Sign(priv, version, data))
	if err := os.WriteFile(filepath.Join(dir, update.ManifestName), b, 0o644); err != nil {
		t.Fatal(err)
	}
	return exe
}

// killByPath stops whatever netfix process now runs from exe — after the
// update A re-executes itself, so it is no longer our child.
func killByPath(exe string) {
	_ = exec.Command("powershell", "-NoProfile", "-Command",
		fmt.Sprintf("Get-Process netfix -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq '%s' } | Stop-Process -Force", exe)).Run()
}

func TestUpdateSpreadsToOlderAgent(t *testing.T) {
	pubKey, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub := base64.StdEncoding.EncodeToString(pubKey)
	root := t.TempDir()

	a := node{name: "UPD-A", ip: "127.0.0.1", agentPort: 48854, uiPort: 48856, peerIP: "127.0.0.2", peerAP: 48954}
	b := node{name: "UPD-B", ip: "127.0.0.2", agentPort: 48954, uiPort: 48956, peerIP: "127.0.0.1", peerAP: 48854}
	dirA, dirB := filepath.Join(root, "A"), filepath.Join(root, "B")
	for _, d := range []string{dirA, dirB} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	exeA := buildSigned(t, dirA, "1.0", pub, priv)
	exeB := buildSigned(t, dirB, "1.1", pub, priv)
	newBytes, _ := os.ReadFile(exeB)

	writeConfig(t, dirA, a)
	writeConfig(t, dirB, b)
	start(t, exeA, dirA, a)
	start(t, exeB, dirB, b)
	t.Cleanup(func() { killByPath(exeA); killByPath(exeB) })
	waitUp(t, a.uiPort)
	waitUp(t, b.uiPort)

	s0, _ := getVersion(a.uiPort)
	if s0.Version != "1.0" {
		t.Fatalf("A should start at 1.0, got %q", s0.Version)
	}

	// Heartbeat runs every 20s; A must pull 1.1 from B, verify, swap, restart.
	deadline := time.Now().Add(2 * time.Minute)
	var last versionState
	for time.Now().Before(deadline) {
		time.Sleep(2 * time.Second)
		if s, err := getVersion(a.uiPort); err == nil {
			last = s
			if s.Version == "1.1" {
				break
			}
		}
	}
	if last.Version != "1.1" {
		t.Fatalf("A did not update to 1.1 (last state %+v)", last)
	}
	got, _ := os.ReadFile(exeA)
	if !bytes.Equal(got, newBytes) {
		t.Fatal("A's exe on disk is not B's signed build")
	}
	if _, err := os.Stat(exeA + ".old"); err != nil {
		t.Error("previous exe should be kept as .old until the new one has run a while")
	}
	t.Logf("A updated 1.0 -> %s", last.Version)
	if last.Config.NodeID != s0.Config.NodeID {
		t.Errorf("update reset A's identity: node %s -> %s (config lost)", s0.Config.NodeID, last.Config.NodeID)
	}

	// The updated A must now be able to serve 1.1 itself (manifest moved along).
	if _, err := os.Stat(filepath.Join(dirA, update.ManifestName)); err != nil {
		t.Error("manifest not installed next to the updated exe")
	}
}
