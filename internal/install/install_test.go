//go:build windows

package install

import (
	"os"
	"path/filepath"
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
