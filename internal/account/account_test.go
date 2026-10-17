package account

import (
	"strings"
	"testing"
)

func TestNewPassword(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 200; i++ {
		p, err := NewPassword()
		if err != nil {
			t.Fatal(err)
		}
		if !ValidPassword(p) || len(p) != 24 {
			t.Fatalf("invalid password %q", p)
		}
		for _, set := range []string{lower, upper, digits, symbols} {
			if !strings.ContainsAny(p, set) {
				t.Fatalf("%q lacks a char from %q", p, set)
			}
		}
		if strings.ContainsAny(p, "\"' %^&|<>") {
			t.Fatalf("%q has a shell-unsafe char", p)
		}
		if seen[p] {
			t.Fatal("password repeated")
		}
		seen[p] = true
	}
}

func TestValidPasswordRejectsInjection(t *testing.T) {
	for _, bad := range []string{"1234", "", "short-Pw1!", `aaaaaaaaaaaaaaaa"; Remove-Item C:\ -r`, "aaaaaaaaaaaaaaaa$(calc)"} {
		if ValidPassword(bad) {
			t.Errorf("%q must be rejected", bad)
		}
	}
}

func TestFingerprint(t *testing.T) {
	a, b := Fingerprint("pw-one-AAAAAAAAAAAA1"), Fingerprint("pw-two-AAAAAAAAAAAA1")
	if a == "" || a == b || len(a) != 12 {
		t.Fatalf("fingerprints %q %q", a, b)
	}
	if Fingerprint("") != "" {
		t.Fatal("no password = no fingerprint")
	}
	if strings.Contains(a, "pw-one") {
		t.Fatal("fingerprint must not reveal the password")
	}
}
