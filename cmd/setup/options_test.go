package main

import (
	"reflect"
	"testing"
)

func TestParseArgs(t *testing.T) {
	o, err := parseArgs([]string{"/SILENT", "--key=abc=def", "-peers=10.0.0.2, 10.0.0.3"})
	if err != nil {
		t.Fatal(err)
	}
	if !o.Silent || o.Key != "abc=def" || !reflect.DeepEqual(o.Peers, []string{"10.0.0.2", "10.0.0.3"}) {
		t.Fatalf("parsed wrong: %+v", o)
	}
	for _, sw := range []string{"/S", "-s", "--silent", "/quiet"} {
		if o, _ := parseArgs([]string{sw}); !o.Silent {
			t.Errorf("%s must mean silent", sw)
		}
	}
	if o, _ := parseArgs([]string{"/uninstall"}); !o.Uninstall {
		t.Error("/uninstall not parsed")
	}
	for _, bad := range [][]string{{"/KEY"}, {"/PEERS=not-an-ip"}, {"/bogus"}} {
		if _, err := parseArgs(bad); err == nil {
			t.Errorf("%v must be rejected", bad)
		}
	}
}

func TestChildArgsRoundTrip(t *testing.T) {
	in := Options{Silent: true, Key: "k", Peers: []string{"10.0.0.2"}, NoLaunch: true}
	out, err := parseArgs(in.childArgs())
	if err != nil {
		t.Fatal(err)
	}
	in.Child = true
	if !reflect.DeepEqual(in, out) {
		t.Fatalf("round trip: %+v != %+v", in, out)
	}
}
