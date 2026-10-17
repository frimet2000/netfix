//go:build windows

package shares

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestUNCRejectsPaths(t *testing.T) {
	for _, ok := range []string{"Docs", "שיתוף", "Scans 2024", "print$"} {
		if _, err := UNC("192.168.0.5", ok); err != nil {
			t.Errorf("%q should be accepted: %v", ok, err)
		}
	}
	// Anything that could turn "open a share" into "open/run something else".
	for _, bad := range []string{`..`, `.`, `Docs\..\..\Windows`, `C:\Windows`, `a/b`, `x*`, "evil\x00", " lead", "trail ", `"q"`} {
		if _, err := UNC("192.168.0.5", bad); err == nil {
			t.Errorf("%q must be rejected", bad)
		}
	}
	if u, _ := UNC("10.0.0.2", "Docs"); u != `\\10.0.0.2\Docs` {
		t.Fatalf("got %s", u)
	}
	if u, _ := UNC("10.0.0.2", ""); u != `\\10.0.0.2` {
		t.Fatalf("got %s", u)
	}
}

func TestListLocal(t *testing.T) {
	s, err := List(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	hasIPC := false
	for _, x := range s {
		if x.Name == "IPC$" {
			hasIPC = true
			if !x.Admin || x.Type != "ipc" {
				t.Errorf("IPC$ classified wrong: %+v", x)
			}
		}
	}
	if !hasIPC {
		t.Errorf("every Windows machine exposes IPC$; got %+v", s)
	}
	t.Logf("%d local shares", len(s))
}

func TestListUnreachableTimesOut(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	start := time.Now()
	_, err := List(ctx, "192.0.2.1") // TEST-NET-1: never answers
	if err == nil {
		t.Fatal("unreachable host must fail")
	}
	if !errors.Is(err, ErrUnreachable) && !errors.Is(err, ErrAccessDenied) {
		t.Logf("error: %v", err)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("List must honour the context deadline")
	}
}
