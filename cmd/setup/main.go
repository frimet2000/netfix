//go:build windows

// NetFixSetup.exe — one-file, Chrome-style installer. Double-click: one UAC
// prompt, no wizard, the control room opens when done. /silent: no prompt,
// no UI, exit code only (for GPO / RMM / PDQ). Re-running it upgrades in
// place; /uninstall removes everything.
//
//	NetFixSetup.exe                       interactive install
//	NetFixSetup.exe /silent /KEY=secret   silent install (elevated shell)
//	NetFixSetup.exe /PEERS=192.168.1.20   pre-join machines by IP
//	NetFixSetup.exe /uninstall [/silent]  remove
//
// Exit codes: 0 ok, 2 bad build, 3 copy failed, 4 service failed,
// 5 agent not answering, 87 bad arguments, 740 needs elevation,
// 1223 UAC cancelled.
package main

import (
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc/eventlog"

	"netfix/internal/config"
	"netfix/internal/install"
	"netfix/internal/update"
)

//go:embed payload
var payloadFS embed.FS

const title = "NetFix Setup"

type exitErr struct {
	code int
	err  error
}

func (e *exitErr) Error() string { return e.err.Error() }

func fail(code int, format string, args ...any) error {
	return &exitErr{code: code, err: fmt.Errorf(format, args...)}
}

var logFile *os.File

func logf(format string, args ...any) {
	line := time.Now().Format("2006-01-02 15:04:05 ") + fmt.Sprintf(format, args...) + "\r\n"
	if logFile != nil {
		_, _ = logFile.WriteString(line)
	}
}

func dataDir() string { return config.DefaultDataDir() }

func logPath() string { return filepath.Join(dataDir(), "install.log") }

func main() {
	opts, err := parseArgs(os.Args[1:])
	if err != nil {
		if !opts.Silent {
			install.MessageBox(title, "Invalid option: "+err.Error()+"\n\nפרמטר לא תקין.", true)
		}
		os.Exit(87)
	}

	if !install.IsElevated() {
		os.Exit(relaunchElevated(opts))
	}

	_ = os.MkdirAll(dataDir(), 0o755)
	if f, err := os.OpenFile(logPath(), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644); err == nil {
		logFile = f
		defer f.Close()
	}
	logf("---- NetFixSetup %s args=%q", config.Version, os.Args[1:])

	if opts.Uninstall {
		err = doUninstall()
	} else {
		err = doInstall(opts)
	}
	code := 0
	if err != nil {
		code = 1
		var ee *exitErr
		if errors.As(err, &ee) {
			code = ee.code
		}
		logf("FAILED (exit %d): %v", code, err)
	} else {
		logf("OK")
	}

	// The elevated child stays invisible; the unelevated parent reports.
	if !opts.Silent && !opts.Child {
		report(opts, code, err)
	}
	if logFile != nil {
		_ = logFile.Close()
	}
	os.Exit(code)
}

// relaunchElevated runs this same exe through one UAC prompt, waits for it,
// then opens the UI from the user's own (unelevated) session.
func relaunchElevated(opts Options) int {
	if opts.Silent {
		// Silent installs come from elevated deployment tools; never pop UAC.
		fmt.Fprintln(os.Stderr, "NetFixSetup /silent must run elevated (administrator / SYSTEM)")
		return 740
	}
	self, err := os.Executable()
	if err != nil {
		install.MessageBox(title, err.Error(), true)
		return 1
	}
	code, err := install.RunElevated(self, opts.childArgs())
	if errors.Is(err, install.ErrCancelled) {
		return 1223
	}
	if err != nil {
		install.MessageBox(title, "Could not get administrator rights: "+err.Error()+"\n\nלא ניתן לקבל הרשאות ניהול.", true)
		return 1
	}
	var runErr error
	if code != 0 {
		runErr = fmt.Errorf("exit code %d", code)
	}
	report(opts, int(code), runErr)
	return int(code)
}

func report(opts Options, code int, err error) {
	switch {
	case err != nil:
		install.MessageBox(title, fmt.Sprintf("Setup failed (code %d).\n%v\n\nDetails in the log:\n%s\n\nההתקנה נכשלה — פרטים ביומן.", code, err, logPath()), true)
	case opts.Uninstall:
		install.MessageBox(title, "NetFix was removed from this computer.\n\nNetFix הוסר מהמחשב.", false)
	case !opts.NoLaunch:
		openURL(uiURL())
	}
}

func uiURL() string {
	// Read-only: this may run unelevated, and config.Load writes the file.
	port := config.DefaultUIPort
	var c struct {
		UIPort int `json:"uiPort"`
	}
	if b, err := os.ReadFile(filepath.Join(dataDir(), "config.json")); err == nil && json.Unmarshal(b, &c) == nil && c.UIPort != 0 {
		port = c.UIPort
	}
	return fmt.Sprintf("http://127.0.0.1:%d/", port)
}

func openURL(u string) {
	verb, _ := windows.UTF16PtrFromString("open")
	file, _ := windows.UTF16PtrFromString(u)
	_ = windows.ShellExecute(0, verb, file, nil, nil, windows.SW_SHOWNORMAL)
}

// ---- install ----

func doInstall(o Options) error {
	payload, err := payloadFS.ReadFile("payload/netfix.exe")
	if err != nil || len(payload) == 0 {
		return fail(2, "NetFixSetup was built without netfix.exe (run build.ps1)")
	}

	// Upgrade in place: the running service holds the exe open.
	if err := install.StopService(30 * time.Second); err != nil {
		logf("warning: %v", err)
	}

	dir := install.Dir()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fail(3, "create %s: %v", dir, err)
	}
	exe := filepath.Join(dir, "netfix.exe")
	manifest, _ := payloadFS.ReadFile("payload/" + update.ManifestName)
	if installed := installedVersion(dir); installed != "" && update.Compare(installed, config.Version) > 0 {
		// The agent already auto-updated past this setup: keep the newer build.
		logf("installed version %s is newer than this setup (%s) — keeping it", installed, config.Version)
	} else {
		if err := writeExe(exe, payload); err != nil {
			return fail(3, "copy netfix.exe: %v", err)
		}
		_ = os.Remove(exe + ".old")
		if len(manifest) > 0 {
			// Lets this agent share its build with peers that are behind.
			if err := os.WriteFile(filepath.Join(dir, update.ManifestName), manifest, 0o644); err != nil {
				logf("warning: manifest: %v", err)
			}
		} else {
			logf("warning: setup has no signed manifest — this agent cannot share updates")
		}
		logf("copied %s %s (%d bytes)", exe, config.Version, len(payload))
	}

	icon, err := install.WriteIcon(dir)
	if err != nil {
		logf("warning: icon: %v", err)
	}

	cfgPath := filepath.Join(dataDir(), "config.json")
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return fail(4, "config: %v", err)
	}
	if o.Key != "" {
		cfg.Key = o.Key
		logf("pairing key set from /KEY")
	}
	for _, ip := range o.Peers {
		cfg.AddPeer(config.Peer{
			IP: ip, Addr: fmt.Sprintf("%s:%d", ip, cfg.AgentPort),
			Manual: true, AddedAt: time.Now().Unix(),
		})
		logf("pre-joined peer %s", ip)
	}
	if err := cfg.Save(); err != nil {
		return fail(4, "config save: %v", err)
	}

	out, err := runHidden(exe, "-install", "-data", dataDir())
	logf("netfix -install: %s", strings.TrimSpace(out))
	if err != nil {
		return fail(4, "service install: %v", err)
	}

	url := fmt.Sprintf("http://127.0.0.1:%d/", cfg.UIPort)
	// Like Chrome: "NetFix" in Start → All apps and on the desktop.
	if err := install.CreateShortcuts(url, icon, true); err != nil {
		logf("warning: %v", err)
	}

	if !waitHTTP(url+"api/state", 30*time.Second) {
		return fail(5, "the NetFix agent did not answer on %s", url)
	}
	logf("agent answering on %s", url)
	return nil
}

// writeExe replaces dst atomically, retrying while a just-stopped process
// still holds the old file.
func writeExe(dst string, data []byte) error {
	tmp := dst + ".new"
	if err := os.WriteFile(tmp, data, 0o755); err != nil {
		return err
	}
	var err error
	for i := 0; i < 10; i++ {
		if err = os.Rename(tmp, dst); err == nil {
			return nil
		}
		time.Sleep(time.Second)
	}
	_ = os.Remove(tmp)
	return err
}

func runHidden(exe string, args ...string) (string, error) {
	cmd := exec.Command(exe, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	b, err := cmd.CombinedOutput()
	return string(b), err
}

func waitHTTP(url string, timeout time.Duration) bool {
	cl := http.Client{Timeout: 2 * time.Second}
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if r, err := cl.Get(url); err == nil {
			r.Body.Close()
			if r.StatusCode == http.StatusOK {
				return true
			}
		}
		time.Sleep(500 * time.Millisecond)
	}
	return false
}

// ---- uninstall ----

func doUninstall() error {
	if err := install.RemoveService(); err != nil {
		logf("service remove: %v", err)
	}
	_ = eventlog.Remove(install.ServiceName)
	install.CloseFirewall()
	install.UnregisterUninstall()
	install.RemoveShortcuts()
	var err error
	for i := 0; i < 10; i++ { // the service process may need a moment to exit
		if err = os.RemoveAll(install.Dir()); err == nil {
			break
		}
		time.Sleep(time.Second)
	}
	if err != nil {
		return fail(3, "remove %s: %v", install.Dir(), err)
	}
	logf("removed (config and logs kept in %s)", dataDir())
	return nil
}

// installedVersion reads the version of the build already in dir from its
// signed manifest ("" when there is none).
func installedVersion(dir string) string {
	b, err := os.ReadFile(filepath.Join(dir, update.ManifestName))
	if err != nil {
		return ""
	}
	var m update.Manifest
	if json.Unmarshal(b, &m) != nil || m.Verify(update.ParsePublicKey(update.PublicKey)) != nil {
		return ""
	}
	return m.Version
}
