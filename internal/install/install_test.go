//go:build windows

package install

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestScheduleDirRemoval(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "NetFix")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "netfix.exe"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := ScheduleDirRemoval(dir); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(dir); os.IsNotExist(err) {
			return
		}
		time.Sleep(300 * time.Millisecond)
	}
	t.Fatal("directory still exists after scheduled removal")
}

func TestScheduleDirRemovalRefusesOtherDirs(t *testing.T) {
	if err := ScheduleDirRemoval(`C:\Windows`); err == nil {
		t.Fatal("must refuse a directory not named NetFix")
	}
}

// On a machine with no Block rules for NetFix nothing may be removed, and
// the call must finish in reasonable time (it runs at every service start).
func TestRemoveBlockRulesNoop(t *testing.T) {
	start := time.Now()
	n, err := RemoveBlockRules(`C:\does-not-exist\netfix.exe`)
	if err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("removed %d rules on a clean machine", n)
	}
	t.Logf("took %s", time.Since(start).Round(time.Millisecond))
}

func TestIconICO(t *testing.T) {
	b := IconICO
	if len(b) < 6 || b[0] != 0 || b[1] != 0 || b[2] != 1 || b[3] != 0 {
		t.Fatal("not an ICO header")
	}
	n := int(b[4]) | int(b[5])<<8
	if n < 4 {
		t.Fatalf("only %d sizes", n)
	}
	sizes := map[int]bool{}
	for i := 0; i < n; i++ {
		e := b[6+16*i:]
		w := int(e[0])
		if w == 0 {
			w = 256
		}
		sizes[w] = true
		off := int(e[12]) | int(e[13])<<8 | int(e[14])<<16 | int(e[15])<<24
		if string(b[off+1:off+4]) != "PNG" {
			t.Fatalf("frame %d is not PNG", i)
		}
	}
	for _, want := range []int{16, 32, 48, 256} {
		if !sizes[want] {
			t.Errorf("missing %dpx frame", want)
		}
	}
}

func TestCreateLnk(t *testing.T) {
	dir := t.TempDir()
	icon, err := WriteIcon(dir)
	if err != nil {
		t.Fatal(err)
	}
	lnk := filepath.Join(dir, "NetFix.lnk")
	if err := CreateLnk(lnk, "http://127.0.0.1:47656/", icon); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("powershell", "-NoProfile", "-Command",
		"$s=(New-Object -ComObject WScript.Shell).CreateShortcut('"+lnk+"'); $s.TargetPath+'|'+$s.Arguments+'|'+$s.IconLocation").Output()
	if err != nil {
		t.Fatal(err)
	}
	got := strings.TrimSpace(string(out))
	if !strings.HasSuffix(strings.ToLower(strings.SplitN(got, "|", 2)[0]), `\explorer.exe`) ||
		!strings.Contains(got, "|http://127.0.0.1:47656/|") || !strings.Contains(got, "netfix.ico,0") {
		t.Fatalf("shortcut wrong: %s", got)
	}
}
