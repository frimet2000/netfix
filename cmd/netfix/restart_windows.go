//go:build windows

package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

// restartAfterUpdate hands over to the freshly installed exe at exePath (the
// path captured at startup — after the swap os.Executable points at .old).
//
// Service: exit abnormally so the SCM recovery action restarts the service
// with the new binary; a detached "sc start" a few seconds later covers
// installs whose recovery actions were never configured.
// Console: start the new exe with the same arguments; it waits for this
// process to exit (NETFIX_WAIT_PID) before binding the same ports.
func restartAfterUpdate(exePath string) {
	time.Sleep(700 * time.Millisecond) // let the "restarting" status reach the UI
	if os.Getenv("NETFIX_SERVICE") == "1" {
		helper := exec.Command("cmd.exe")
		helper.SysProcAttr = &syscall.SysProcAttr{
			HideWindow:    true,
			CreationFlags: windows.CREATE_NO_WINDOW | windows.DETACHED_PROCESS,
			CmdLine:       fmt.Sprintf(`cmd.exe /c ping -n 8 127.0.0.1 >nul & sc start %s`, svcName),
		}
		_ = helper.Start()
		os.Exit(3)
	}
	cmd := exec.Command(exePath, os.Args[1:]...)
	cmd.Env = append(os.Environ(), "NETFIX_WAIT_PID="+strconv.Itoa(os.Getpid()))
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Start(); err != nil {
		fmt.Fprintln(os.Stderr, "restart after update failed:", err)
		return
	}
	os.Exit(0)
}

// waitForPreviousInstance blocks until the process that launched us after an
// update has exited (max 20s), so its ports are free.
func waitForPreviousInstance() {
	pid, err := strconv.Atoi(os.Getenv("NETFIX_WAIT_PID"))
	if err != nil || pid <= 0 {
		return
	}
	_ = os.Unsetenv("NETFIX_WAIT_PID")
	h, err := windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(pid))
	if err != nil {
		return // already gone
	}
	defer windows.CloseHandle(h)
	_, _ = windows.WaitForSingleObject(h, 20000)
}

// restrictDataDir limits the data folder (channel key, sharing-account
// password) to SYSTEM and Administrators. The rule is set on the folder only
// and the files are then reset to inherit it: applying folder inheritance
// flags to the files themselves (the 1.3–1.5 behaviour) left them with no
// access at all, so even the service could not read its own config.
// SIDs keep it language-neutral.
func restrictDataDir(dir string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	run := func(args ...string) error {
		cmd := exec.Command("icacls", args...)
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
		return cmd.Run()
	}
	if err := run(dir, "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F", "/C", "/Q"); err != nil {
		return err
	}
	return run(filepath.Join(dir, "*"), "/reset", "/T", "/C", "/Q")
}
