package agent

import (
	"testing"

	"netfix/internal/diag"
	"netfix/internal/fix"
	"netfix/internal/smbprobe"
)

func TestCollectFixIDs(t *testing.T) {
	issues := []diag.Issue{
		{ID: "a", Fixes: []string{"profile-private", "fw:smb"}},
		{ID: "b", Fixes: []string{"fw:smb"}},
	}

	got := collectFixIDs(issues, smbprobe.Result{Reachable: true, Class: "ok"})
	if len(got) != 2 || got[0] != "profile-private" || got[1] != "fw:smb" {
		t.Fatalf("healthy probe: got %v", got)
	}

	got = collectFixIDs(issues, smbprobe.Result{Reachable: false, Class: "refused"})
	want := map[string]bool{"profile-private": true, "fw:smb": true, "service:LanmanServer": true, "dns:flush": true}
	if len(got) != len(want) {
		t.Fatalf("refused probe: got %v", got)
	}
	for _, id := range got {
		if !want[id] {
			t.Fatalf("unexpected fix %q in %v", id, got)
		}
	}

	// Security hardening is never relaxed automatically.
	got = collectFixIDs(nil, smbprobe.Result{Reachable: true, Class: "ok", SigningRequired: true})
	if len(got) != 0 {
		t.Fatalf("signing required must not trigger a fix: got %v", got)
	}

	// Every ID the pipeline can produce must exist in the fix registry.
	known := map[string]bool{}
	for _, id := range fix.Known() {
		known[id] = true
	}
	for _, id := range collectFixIDs(nil, smbprobe.Result{Class: "timeout", SigningRequired: true}) {
		if !known[id] {
			t.Errorf("pipeline emits unregistered fix %q", id)
		}
	}
}

func TestWorkgroupMismatch(t *testing.T) {
	local := diag.Snapshot{Workgroup: "OFFICE"}
	if _, ok := workgroupMismatch(local, diag.Snapshot{Workgroup: "office"}); ok {
		t.Fatal("case-insensitive equal names are not a mismatch")
	}
	iss, ok := workgroupMismatch(local, diag.Snapshot{Machine: "PC2", Workgroup: "WORKGROUP"})
	if !ok || len(iss.Fixes) != 1 || iss.Fixes[0] != "workgroup:set" {
		t.Fatalf("mismatch not flagged: %+v", iss)
	}
	if _, ok := workgroupMismatch(local, diag.Snapshot{Workgroup: "X", PartOfDomain: true}); ok {
		t.Fatal("domain-joined peer must not be moved to a workgroup")
	}
	if _, ok := workgroupMismatch(diag.Snapshot{Workgroup: "bad name'"}, diag.Snapshot{Workgroup: "X"}); ok {
		t.Fatal("invalid local workgroup name must not be propagated")
	}
}

// The sharing-account step must come after every step that uses the pooled
// peer connection: its first run pairs the channel, which drops that
// connection. Only "verify" (a plain SMB probe) may follow it.
func TestAccountStepOrder(t *testing.T) {
	steps := pipelineSteps()
	idx := map[string]int{}
	for i, s := range steps {
		idx[s.Key] = i
	}
	acc, ok := idx["account"]
	if !ok {
		t.Fatal("repair pipeline has no sharing-account step")
	}
	for _, k := range []string{"reach", "remote-diag", "probe-a", "fix-remote", "hosts", "visible"} {
		if idx[k] > acc {
			t.Errorf("step %s runs after the account step", k)
		}
	}
	if steps[len(steps)-1].Key != "verify" || acc != len(steps)-2 {
		t.Errorf("account must be the step right before verify, got index %d of %d", acc, len(steps))
	}
}
