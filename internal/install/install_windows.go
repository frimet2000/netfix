//go:build windows

// Package install holds the machine-wide install/uninstall steps shared by
// NetFixSetup.exe and "netfix.exe -uninstall": the Windows service, firewall
// rules, the Apps & Features entry, shortcuts and file removal.
package install

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const (
	ServiceName  = "NetFixAgent"
	DisplayName  = "NetFix Workgroup"
	uninstallKey = `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\NetFix`
	shortcutName = "NetFix.url"
)

// Firewall rules opened for the agent channel and LAN discovery.
var firewallRules = []struct{ Name, Proto string; Port int }{
	{"NetFix Agent Port", "TCP", 47654},
	{"NetFix Discovery", "UDP", 47655},
}

// Dir is the machine-wide install directory (C:\Program Files\NetFix).
func Dir() string {
	base := os.Getenv("ProgramFiles")
	if base == "" {
		base = `C:\Program Files`
	}
	return filepath.Join(base, "NetFix")
}

// IsElevated reports whether this process runs with a full admin token.
func IsElevated() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}

var (
	shell32            = windows.NewLazySystemDLL("shell32.dll")
	procShellExecuteEx = shell32.NewProc("ShellExecuteExW")
)

// shellExecuteInfo mirrors SHELLEXECUTEINFOW.
type shellExecuteInfo struct {
	cbSize       uint32
	fMask        uint32
	hwnd         uintptr
	lpVerb       *uint16
	lpFile       *uint16
	lpParameters *uint16
	lpDirectory  *uint16
	nShow        int32
	hInstApp     uintptr
	lpIDList     uintptr
	lpClass      *uint16
	hkeyClass    uintptr
	dwHotKey     uint32
	hIconOrMon   uintptr
	hProcess     windows.Handle
}

// ErrCancelled is returned when the user declines the UAC prompt.
var ErrCancelled = errors.New("UAC elevation was cancelled")

// RunElevated starts exe with args through a single UAC prompt ("runas"),
// waits for it and returns its exit code.
func RunElevated(exe string, args []string) (uint32, error) {
	const seeMaskNoCloseProcess = 0x40
	verb, _ := windows.UTF16PtrFromString("runas")
	file, _ := windows.UTF16PtrFromString(exe)
	params, _ := windows.UTF16PtrFromString(windows.ComposeCommandLine(args))
	info := shellExecuteInfo{
		fMask:        seeMaskNoCloseProcess,
		lpVerb:       verb,
		lpFile:       file,
		lpParameters: params,
		nShow:        windows.SW_HIDE,
	}
	info.cbSize = uint32(unsafe.Sizeof(info))
	r, _, err := procShellExecuteEx.Call(uintptr(unsafe.Pointer(&info)))
	if r == 0 {
		if errors.Is(err, windows.ERROR_CANCELLED) {
			return 0, ErrCancelled
		}
		return 0, fmt.Errorf("ShellExecuteEx: %w", err)
	}
	if info.hProcess == 0 {
		return 0, errors.New("elevated process handle missing")
	}
	defer windows.CloseHandle(info.hProcess)
	if _, err := windows.WaitForSingleObject(info.hProcess, windows.INFINITE); err != nil {
		return 0, err
	}
	var code uint32
	if err := windows.GetExitCodeProcess(info.hProcess, &code); err != nil {
		return 0, err
	}
	return code, nil
}

// ---- service ----

// StopService stops the agent service if present and waits until it is down
// (so its exe can be replaced during an upgrade).
func StopService(timeout time.Duration) error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(ServiceName)
	if err != nil {
		return nil // not installed
	}
	defer s.Close()
	return stopAndWait(s, timeout)
}

func stopAndWait(s *mgr.Service, timeout time.Duration) error {
	st, err := s.Query()
	if err != nil {
		return err
	}
	if st.State == svc.Stopped {
		return nil
	}
	_, _ = s.Control(svc.Stop)
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if st, err = s.Query(); err == nil && st.State == svc.Stopped {
			return nil
		}
		time.Sleep(300 * time.Millisecond)
	}
	return fmt.Errorf("service %s did not stop within %s", ServiceName, timeout)
}

// InstallService creates (or updates) the auto-start service running as
// LocalSystem — full admin rights, needed for every repair — with automatic
// restart on failure, then starts it.
func InstallService(exe string) error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()

	cfg := mgr.Config{
		StartType:        mgr.StartAutomatic,
		DisplayName:      "NetFix Workgroup Agent",
		Description:      "NetFix — diagnoses and repairs workgroup file sharing",
		DelayedAutoStart: false,
	}
	s, err := m.OpenService(ServiceName)
	if err == nil {
		cur, e := s.Config()
		if e == nil {
			cur.BinaryPathName = windows.EscapeArg(exe)
			cur.StartType = cfg.StartType
			cur.ServiceStartName = "LocalSystem"
			_ = s.UpdateConfig(cur)
		}
	} else {
		s, err = m.CreateService(ServiceName, exe, cfg)
		if err != nil {
			return fmt.Errorf("CreateService: %w", err)
		}
	}
	defer s.Close()

	restart := mgr.RecoveryAction{Type: mgr.ServiceRestart, Delay: 5 * time.Second}
	_ = s.SetRecoveryActions([]mgr.RecoveryAction{restart, restart, restart}, 24*60*60)

	if st, err := s.Query(); err == nil && st.State == svc.Running {
		return nil
	}
	return s.Start()
}

// RemoveService stops and deletes the agent service.
func RemoveService() error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(ServiceName)
	if err != nil {
		return nil
	}
	defer s.Close()
	_ = stopAndWait(s, 15*time.Second)
	return s.Delete()
}

// ---- firewall ----

func netsh(args ...string) error {
	cmd := exec.Command("netsh", args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	return cmd.Run()
}

// OpenFirewall (re)creates the inbound rules on every profile — removing old
// copies first so reinstalls do not pile up duplicates.
func OpenFirewall() error {
	var errs []error
	for _, r := range firewallRules {
		_ = netsh("advfirewall", "firewall", "delete", "rule", "name="+r.Name)
		if err := netsh("advfirewall", "firewall", "add", "rule", "name="+r.Name,
			"dir=in", "action=allow", "protocol="+r.Proto, fmt.Sprintf("localport=%d", r.Port), "profile=any"); err != nil {
			errs = append(errs, fmt.Errorf("firewall %s: %w", r.Name, err))
		}
	}
	return errors.Join(errs...)
}

// CloseFirewall removes NetFix's own rules.
func CloseFirewall() {
	for _, r := range firewallRules {
		_ = netsh("advfirewall", "firewall", "delete", "rule", "name="+r.Name)
	}
}

// ---- Apps & Features entry ----

// RegisterUninstall writes the Settings → Apps entry, including a quiet
// uninstall string for RMM/GPO tools.
func RegisterUninstall(exe, version string) error {
	k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, uninstallKey, registry.ALL_ACCESS)
	if err != nil {
		return err
	}
	defer k.Close()
	q := windows.EscapeArg(exe)
	vals := map[string]string{
		"DisplayName":          DisplayName,
		"DisplayVersion":       version,
		"Publisher":            "NetFix",
		"DisplayIcon":          exe,
		"InstallLocation":      filepath.Dir(exe),
		"UninstallString":      q + " -uninstall",
		"QuietUninstallString": q + " -uninstall -silent",
	}
	for n, v := range vals {
		if err := k.SetStringValue(n, v); err != nil {
			return err
		}
	}
	_ = k.SetDWordValue("NoModify", 1)
	_ = k.SetDWordValue("NoRepair", 1)
	if fi, err := os.Stat(exe); err == nil {
		_ = k.SetDWordValue("EstimatedSize", uint32(fi.Size()/1024))
	}
	return nil
}

// UnregisterUninstall removes the Apps & Features entry.
func UnregisterUninstall() {
	_ = registry.DeleteKey(registry.LOCAL_MACHINE, uninstallKey)
}

// ---- shortcuts ----

func shortcutPaths() []string {
	var out []string
	for _, id := range []*windows.KNOWNFOLDERID{windows.FOLDERID_CommonPrograms, windows.FOLDERID_PublicDesktop} {
		if dir, err := windows.KnownFolderPath(id, 0); err == nil {
			out = append(out, filepath.Join(dir, shortcutName))
		}
	}
	return out
}

// CreateShortcuts drops Start-menu and desktop shortcuts that open the
// control-room UI for every user on the machine.
func CreateShortcuts(uiURL, icon string) {
	body := "[InternetShortcut]\r\nURL=" + uiURL + "\r\nIconFile=" + icon + "\r\nIconIndex=0\r\n"
	for _, p := range shortcutPaths() {
		_ = os.WriteFile(p, []byte(body), 0o644)
	}
}

// RemoveShortcuts deletes the shortcuts created by CreateShortcuts.
func RemoveShortcuts() {
	for _, p := range shortcutPaths() {
		_ = os.Remove(p)
	}
}

// ScheduleDirRemoval deletes dir a few seconds after this process exits — a
// running exe cannot delete its own folder.
func ScheduleDirRemoval(dir string) error {
	if !strings.EqualFold(filepath.Base(dir), "NetFix") {
		return fmt.Errorf("refusing to remove unexpected directory %q", dir)
	}
	cmd := exec.Command("cmd.exe")
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: windows.CREATE_NO_WINDOW | windows.DETACHED_PROCESS,
		// Retry for ~30s: the stopped service process or antivirus may still
		// hold netfix.exe open for a moment.
		CmdLine: fmt.Sprintf(`cmd.exe /c for /l %%i in (1,1,15) do (ping -n 3 127.0.0.1 >nul & if exist "%[1]s" rd /s /q "%[1]s")`, dir),
	}
	return cmd.Start()
}

// MessageBox shows a simple dialog (used only in interactive mode).
func MessageBox(title, text string, isError bool) {
	t, _ := windows.UTF16PtrFromString(title)
	m, _ := windows.UTF16PtrFromString(text)
	flags := uint32(windows.MB_OK | windows.MB_SETFOREGROUND | 0x00100000 /* MB_RTLREADING */ | 0x00080000 /* MB_RIGHT */)
	if isError {
		flags |= windows.MB_ICONERROR
	} else {
		flags |= windows.MB_ICONINFORMATION
	}
	_, _ = windows.MessageBox(0, m, t, flags)
}

// RemoveBlockRules deletes inbound firewall rules that BLOCK this exe or the
// NetFix ports — what Windows creates when someone clicks "Cancel" on the
// "allow this app" prompt. Block rules beat allow rules, so one of them
// silently cuts a computer off from the others. Returns how many were removed.
func RemoveBlockRules(exe string) (int, error) {
	script := fmt.Sprintf(`
$exe = '%s'
$rules = @()
$rules += Get-NetFirewallApplicationFilter -ErrorAction SilentlyContinue | Where-Object { $_.Program -eq $exe } | Get-NetFirewallRule -ErrorAction SilentlyContinue
$rules += Get-NetFirewallPortFilter -ErrorAction SilentlyContinue | Where-Object { $_.LocalPort -in '47654','47655' } | Get-NetFirewallRule -ErrorAction SilentlyContinue
$block = $rules | Where-Object { $_ -and $_.Action -eq 'Block' -and $_.Direction -eq 'Inbound' } | Sort-Object Name -Unique
$block | Remove-NetFirewallRule -ErrorAction SilentlyContinue
@($block).Count`, strings.ReplaceAll(exe, "'", "''"))
	cmd := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "-")
	cmd.Stdin = strings.NewReader(script)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	out, err := cmd.Output()
	if err != nil {
		return 0, err
	}
	n := 0
	fmt.Sscanf(strings.TrimSpace(string(out)), "%d", &n)
	return n, nil
}
