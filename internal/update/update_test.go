package update

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type nopLog struct{}

func (nopLog) Info(string, string, ...any) {}
func (nopLog) Warn(string, string, ...any) {}

func keypair(t *testing.T) (string, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(pub), priv
}

// writeBuild puts an "exe" and its signed manifest in a fresh dir.
func writeBuild(t *testing.T, priv ed25519.PrivateKey, version string, body []byte) string {
	t.Helper()
	dir := t.TempDir()
	exe := filepath.Join(dir, "netfix.exe")
	if err := os.WriteFile(exe, body, 0o755); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(Sign(priv, version, body))
	if err := os.WriteFile(filepath.Join(dir, ManifestName), b, 0o644); err != nil {
		t.Fatal(err)
	}
	return exe
}

// rpc routes calls to a serving Manager through a JSON round trip, exactly
// like the peer channel does.
type rpc struct{ srv *Manager }

func (r rpc) Call(_ context.Context, method string, params any, out any) error {
	var res any
	var err error
	switch method {
	case "update.info":
		res, err = r.srv.Info()
	case "update.chunk":
		p := params.(map[string]int64)
		res, err = r.srv.Chunk(p["offset"], p["length"])
	default:
		return fmt.Errorf("unknown %s", method)
	}
	if err != nil {
		return err
	}
	b, _ := json.Marshal(res)
	return json.Unmarshal(b, out)
}

func TestVersions(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"1.0", "1.0", 0}, {"1.1", "1.0", 1}, {"1.9", "1.10", -1}, {"2.0", "1.99", 1}, {"junk", "1.0", -1},
	}
	for _, c := range cases {
		if got := Compare(c.a, c.b); got != c.want {
			t.Errorf("Compare(%s,%s)=%d want %d", c.a, c.b, got, c.want)
		}
	}
	for in, want := range map[string]string{"1.0": "1.1", "1.9": "1.10", "2.3": "2.4"} {
		if got, _ := Next(in); got != want {
			t.Errorf("Next(%s)=%s want %s", in, got, want)
		}
	}
	for _, bad := range []string{"1", "1.0.0", "a.b", "-1.0", ""} {
		if _, _, err := Parse(bad); err == nil {
			t.Errorf("Parse(%q) should fail", bad)
		}
	}
}

func TestSignVerify(t *testing.T) {
	pubB64, priv := keypair(t)
	pub := ParsePublicKey(pubB64)
	man := Sign(priv, "1.3", []byte("exe bytes"))
	if err := man.Verify(pub); err != nil {
		t.Fatal(err)
	}
	forged := man
	forged.Version = "9.9" // relabelling a real build must break the signature
	if forged.Verify(pub) == nil {
		t.Fatal("changed version must not verify")
	}
	otherPub, _ := keypair(t)
	if man.Verify(ParsePublicKey(otherPub)) == nil {
		t.Fatal("other key must not verify")
	}
	if man.Verify(nil) == nil {
		t.Fatal("no compiled key must refuse updates")
	}
}

func TestPullInstallsNewerBuild(t *testing.T) {
	pub, priv := keypair(t)
	newBody := []byte(strings.Repeat("NEW-BUILD-", 200000)) // ~2 MB → several chunks
	srv := New("1.1", writeBuild(t, priv, "1.1", newBody), pub, nopLog{})
	if _, err := srv.Info(); err != nil {
		t.Fatalf("server should share its signed build: %v", err)
	}

	clientExe := writeBuild(t, priv, "1.0", []byte("old build"))
	cli := New("1.0", clientExe, pub, nopLog{})
	restarted := make(chan struct{}, 1)
	cli.Restart = func() { restarted <- struct{}{} }

	if !cli.Offer("1.1") || cli.Offer("1.0") {
		t.Fatal("Offer must want only strictly newer versions")
	}
	if err := cli.Pull(context.Background(), "PC2", rpc{srv}); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(clientExe)
	if string(got) != string(newBody) {
		t.Fatal("exe was not replaced with the new build")
	}
	if old, _ := os.ReadFile(clientExe + ".old"); string(old) != "old build" {
		t.Fatal("previous exe must be kept as .old")
	}
	select {
	case <-restarted:
	case <-time.After(2 * time.Second):
		t.Fatal("Restart not called")
	}
	// After restart the new exe must be able to serve 1.1 onwards.
	again := New("1.1", clientExe, pub, nopLog{})
	if _, err := again.Info(); err != nil {
		t.Fatalf("updated agent cannot share its build: %v", err)
	}
	if st := cli.Status(); st.State != "restarting" || st.Version != "1.1" {
		t.Fatalf("status %+v", st)
	}
}

func TestPullRefusesDowngradeAndForgery(t *testing.T) {
	pub, priv := keypair(t)
	_, evil := keypair(t)

	older := New("1.0", writeBuild(t, priv, "1.0", []byte("v1.0")), pub, nopLog{})
	cliExe := writeBuild(t, priv, "1.2", []byte("v1.2"))
	cli := New("1.2", cliExe, pub, nopLog{})
	if err := cli.Pull(context.Background(), "old", rpc{older}); err == nil {
		t.Fatal("downgrade must be refused")
	}

	// A build signed with another key: the serving agent itself must not
	// trust it, and a client must not either.
	forgedExe := writeBuild(t, evil, "9.9", []byte("malware"))
	if _, err := New("9.9", forgedExe, pub, nopLog{}).Info(); err == nil {
		t.Fatal("agent must not serve a build signed by a foreign key")
	}
	if err := cli.StageFile(forgedExe); err == nil {
		t.Fatal("foreign-key build must be refused")
	}
	if b, _ := os.ReadFile(cliExe); string(b) != "v1.2" {
		t.Fatal("exe changed after refused update")
	}
}

type tamper struct{ rpc }

func (t tamper) Call(ctx context.Context, method string, params any, out any) error {
	err := t.rpc.Call(ctx, method, params, out)
	if method == "update.chunk" {
		if p, ok := out.(*[]byte); ok && len(*p) > 0 {
			(*p)[0] ^= 0xFF // flip a byte in transit
		}
	}
	return err
}

func TestPullRejectsTamperedBytes(t *testing.T) {
	pub, priv := keypair(t)
	srv := New("1.1", writeBuild(t, priv, "1.1", []byte("good new build")), pub, nopLog{})
	cliExe := writeBuild(t, priv, "1.0", []byte("old"))
	cli := New("1.0", cliExe, pub, nopLog{})
	if err := cli.Pull(context.Background(), "mitm", tamper{rpc{srv}}); err == nil {
		t.Fatal("tampered download must be rejected")
	}
	if b, _ := os.ReadFile(cliExe); string(b) != "old" {
		t.Fatal("exe replaced by tampered bytes")
	}
	if cli.Status().State != "failed" {
		t.Fatalf("status %+v", cli.Status())
	}
}

func TestStageFileLocalBuild(t *testing.T) {
	pub, priv := keypair(t)
	build := writeBuild(t, priv, "1.4", []byte("fresh local build"))
	cliExe := writeBuild(t, priv, "1.3", []byte("installed"))
	cli := New("1.3", cliExe, pub, nopLog{})
	if err := cli.StageFile(build); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(cliExe); string(b) != "fresh local build" {
		t.Fatal("local build not installed")
	}
}
