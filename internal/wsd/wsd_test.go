package wsd

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestParseComputer(t *testing.T) {
	body := `<soap:Envelope><soap:Body><wsd:ProbeMatches><wsd:ProbeMatch>` +
		`<pub:Computer>DESKTOP-VL19LQG/Workgroup:WORKGROUP</pub:Computer>` +
		`</wsd:ProbeMatch></wsd:ProbeMatches></soap:Body></soap:Envelope>`
	n, wg := ParseComputer(body)
	if n != "DESKTOP-VL19LQG" || wg != "WORKGROUP" {
		t.Fatalf("got %q %q", n, wg)
	}
	if n, _ := ParseComputer("<x>nothing</x>"); n != "" {
		t.Fatal("no Computer tag must give no name")
	}
}

func TestProbeMessageWellFormed(t *testing.T) {
	m := string(probeMessage())
	for _, want := range []string{"discovery/Probe", "pub:Computer", "urn:uuid:"} {
		if !strings.Contains(m, want) {
			t.Fatalf("probe lacks %q", want)
		}
	}
}

// Live: on a network with other Windows computers, at least the probe runs
// without error (answers depend on the LAN).
func TestProbeRuns(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	got, err := Probe(ctx, "0.0.0.0", 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%d computers answered: %+v", len(got), got)
}
