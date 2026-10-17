//go:build windows

package main

import (
	"os/exec"

	"netfix/internal/discovery"
)

func localIPs() []string { return discovery.LocalIPv4s() }

func openBrowser(url string) {
	cmd := exec.Command("cmd", "/c", "start", "", url)
	_ = cmd.Run()
}
