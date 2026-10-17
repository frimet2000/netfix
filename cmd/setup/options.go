package main

import (
	"fmt"
	"net"
	"strings"
)

// Options are the setup command-line switches. Windows-style (/silent),
// GNU-style (--silent) and single-dash forms are all accepted, like the
// Chrome installer.
type Options struct {
	Silent    bool     // no UAC prompt, no dialogs, no browser; exit code only
	Uninstall bool     // remove NetFix instead of installing
	NoLaunch  bool     // install interactively but do not open the UI
	Key       string   // shared pairing secret written to config.json
	Peers     []string // IPs pre-joined as peers
	Child     bool     // internal: this is the elevated re-launch
}

func parseArgs(args []string) (Options, error) {
	var o Options
	for _, raw := range args {
		a := strings.TrimLeft(raw, "/-")
		name, val, hasVal := strings.Cut(a, "=")
		switch strings.ToLower(name) {
		case "s", "silent", "q", "quiet", "verysilent":
			o.Silent = true
		case "uninstall", "u", "remove":
			o.Uninstall = true
		case "nolaunch", "no-launch", "noui":
			o.NoLaunch = true
		case "key":
			if !hasVal || val == "" {
				return o, fmt.Errorf("%s needs a value: /KEY=secret", raw)
			}
			o.Key = val
		case "peers", "peer":
			for _, ip := range strings.Split(val, ",") {
				ip = strings.TrimSpace(ip)
				if ip == "" {
					continue
				}
				if net.ParseIP(ip) == nil {
					return o, fmt.Errorf("invalid peer IP %q", ip)
				}
				o.Peers = append(o.Peers, ip)
			}
		case "elevated-child":
			o.Child = true
		default:
			return o, fmt.Errorf("unknown option %q", raw)
		}
	}
	return o, nil
}

// childArgs rebuilds the argument list for the elevated re-launch.
func (o Options) childArgs() []string {
	var out []string
	if o.Silent {
		out = append(out, "/silent")
	}
	if o.Uninstall {
		out = append(out, "/uninstall")
	}
	if o.NoLaunch {
		out = append(out, "/nolaunch")
	}
	if o.Key != "" {
		out = append(out, "/KEY="+o.Key)
	}
	if len(o.Peers) > 0 {
		out = append(out, "/PEERS="+strings.Join(o.Peers, ","))
	}
	return append(out, "--elevated-child")
}
