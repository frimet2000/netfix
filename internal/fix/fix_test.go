package fix

import (
	"context"
	"testing"

	"netfix/internal/i18n"
)

// Every fix ID that diag/pipeline can emit must be registered, otherwise the
// repair step reports "unknown fix" instead of repairing.
func TestAllExpectedFixesRegistered(t *testing.T) {
	known := map[string]bool{}
	for _, id := range Known() {
		known[id] = true
	}
	for _, id := range []string{
		"profile-private", "fw:smb", "fw:netfix", "reg:sign-req", "reg:lmcompat",
		"reg:guest", "reg:smb1-off", "service:LanmanServer", "service:LanmanWorkstation",
		"service:fdPHost", "service:FDResPub", "service:restart-server",
		"hosts:sync", "dns:flush", "netbios:flush",
		"smb:enable-smb2", "reg:client-sign-req", "workgroup:set", "discovery:republish", "net:prefer-lan",
	} {
		if !known[id] {
			t.Errorf("fix %q not registered", id)
		}
	}
}

func TestDryRunNeverExecutes(t *testing.T) {
	executed := false
	Register(Fix{ID: "test:probe", Title: i18n.T("t", "t"), Apply: func(context.Context, Args) (string, error) {
		executed = true
		return "", nil
	}})
	SetDryRun(true)
	defer SetDryRun(false)

	rs := RunAll(context.Background(), []string{"test:probe", "reg:sign-req", "hosts:sync"}, Args{})
	if executed {
		t.Fatal("dry-run executed a fix")
	}
	for _, r := range rs {
		if !r.OK {
			t.Errorf("dry-run result not OK: %+v", r)
		}
	}
}

func TestUnknownFixIsError(t *testing.T) {
	r := Run(context.Background(), "no-such-fix", Args{})
	if r.OK {
		t.Fatal("unknown fix must fail, not silently succeed")
	}
}

func TestValidWorkgroup(t *testing.T) {
	for _, ok := range []string{"WORKGROUP", "OFFICE", "home-net", "A1_b"} {
		if !ValidWorkgroup(ok) {
			t.Errorf("%q should be valid", ok)
		}
	}
	for _, bad := range []string{"", "x'; Remove-Item C:/ -r; '", "TOO-LONG-WORKGROUP-NAME", "a b", "-lead", "קבוצה"} {
		if ValidWorkgroup(bad) {
			t.Errorf("%q should be rejected", bad)
		}
	}
}

func TestWorkgroupFixRejectsInjection(t *testing.T) {
	r := Run(context.Background(), "workgroup:set", Args{Workgroup: "x'; Stop-Computer; '"})
	if r.OK {
		t.Fatal("malicious workgroup name must be refused before reaching PowerShell")
	}
}

func TestCatalogBilingual(t *testing.T) {
	for id, title := range Catalog() {
		if id == "test:probe" {
			continue
		}
		if title.EN == "" || title.HE == "" {
			t.Errorf("fix %s missing a translation: %+v", id, title)
		}
	}
}
