package discovery

import "testing"

func TestPickIPv4SkipsLinkLocal(t *testing.T) {
	cases := []struct {
		in   []string
		want string
	}{
		{[]string{"169.254.238.48", "192.168.0.114", "169.254.1.1"}, "192.168.0.114"},
		{[]string{"169.254.9.9", "8.8.4.4", "10.0.0.7"}, "10.0.0.7"},
		{[]string{"169.254.9.9", "8.8.4.4"}, "8.8.4.4"},
		{[]string{"169.254.9.9"}, "169.254.9.9"},
		{nil, "127.0.0.1"},
	}
	for _, c := range cases {
		if got := pickIPv4(c.in); got != c.want {
			t.Errorf("pickIPv4(%v) = %s, want %s", c.in, got, c.want)
		}
	}
}

func TestPreferredIPv4NotLinkLocal(t *testing.T) {
	ip := PreferredIPv4()
	if len(ip) >= 8 && ip[:8] == "169.254." {
		for _, s := range LocalIPv4s() {
			if s[:8] != "169.254." {
				t.Fatalf("chose link-local %s while %s exists", ip, s)
			}
		}
	}
	t.Logf("preferred IPv4: %s", ip)
}
