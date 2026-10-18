package wexec

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"
)

// Guards the argv bug where every PowerShell call failed with
// "The term '-NoProfile' is not recognized".
func TestPSRunsScriptsWithQuotes(t *testing.T) {
	r, err := PS(context.Background(), `$x = "a b"; Write-Output ('{0}|{1}' -f $x, 'c"d')`, 20*time.Second)
	if err != nil || r.ExitCode != 0 {
		t.Fatalf("exit=%d err=%v stderr=%s", r.ExitCode, err, r.Stderr)
	}
	if strings.TrimSpace(r.Stdout) != `a b|c"d` {
		t.Fatalf("stdout=%q", r.Stdout)
	}
}

func TestPSJSONObjectIntoSlice(t *testing.T) {
	var rows []struct{ N int }
	if err := PSJSON(context.Background(), "[pscustomobject]@{N=7} | ConvertTo-Json -Compress", 20*time.Second, &rows); err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].N != 7 {
		t.Fatalf("rows=%+v", rows)
	}
}

func TestPSUnicodeAndEnv(t *testing.T) {
	r, err := PSEnv(context.Background(), `Write-Output ("שיתוף|" + $env:NETFIX_T)`, 20*time.Second, []string{"NETFIX_T=secret-value"})
	if err != nil || r.ExitCode != 0 {
		t.Fatalf("exit=%d err=%v stderr=%s", r.ExitCode, err, r.Stderr)
	}
	if strings.TrimSpace(r.Stdout) != "שיתוף|secret-value" {
		t.Fatalf("stdout=%q", r.Stdout)
	}
}

// The temporary script must not outlive the call (it is the only copy of
// the repair command on disk).
func TestScriptFileCleanup(t *testing.T) {
	p, cleanup, err := scriptFile("Write-Output 1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(p); err != nil {
		t.Fatal(err)
	}
	cleanup()
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Fatal("script file left behind")
	}
}
