//go:build windows

// Package shares lists SMB shares through the Win32 NetShareEnum API — the
// same data "net view" shows, but independent of the Windows display
// language — and opens a share in the logged-on user's Explorer.
package shares

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Share is one shared resource.
type Share struct {
	Name   string `json:"name"`
	Type   string `json:"type"` // disk | print | ipc | device
	Remark string `json:"remark,omitempty"`
	Path   string `json:"path,omitempty"` // local path (only for this computer's own shares)
	Admin  bool   `json:"admin"`          // C$, ADMIN$, IPC$ … (STYPE_SPECIAL or trailing $)
}

var (
	netapi32         = windows.NewLazySystemDLL("netapi32.dll")
	procNetShareEnum = netapi32.NewProc("NetShareEnum")
)

const (
	maxPreferredLength = 0xFFFFFFFF
	errMoreData        = 234
	stypeMask          = 0x000000FF
	stypeSpecial       = 0x80000000
)

type shareInfo1 struct {
	Netname *uint16
	Type    uint32
	Remark  *uint16
}

type shareInfo2 struct {
	Netname     *uint16
	Type        uint32
	Remark      *uint16
	Permissions uint32
	MaxUses     uint32
	CurrentUses uint32
	Path        *uint16
	Passwd      *uint16
}

// ErrAccessDenied means the remote computer refused to list its shares to
// this identity (common when NetFix runs as SYSTEM: workgroup peers see it
// as an anonymous caller).
var ErrAccessDenied = errors.New("access denied")

// ErrUnreachable means no SMB server answered at that address.
var ErrUnreachable = errors.New("not reachable over SMB")

// List enumerates shares on server ("" = this computer). Remote calls run
// with ctx's deadline because NetShareEnum can block for a long time on an
// unreachable host.
func List(ctx context.Context, server string) ([]Share, error) {
	type result struct {
		s   []Share
		err error
	}
	ch := make(chan result, 1)
	go func() {
		s, err := list(server)
		ch <- result{s, err}
	}()
	select {
	case r := <-ch:
		return r.s, r.err
	case <-ctx.Done():
		return nil, ErrUnreachable
	}
}

func list(server string) ([]Share, error) {
	var srv *uint16
	level := uint32(2) // includes the local path; needs admin — the agent runs as SYSTEM
	if server != "" {
		srv, _ = windows.UTF16PtrFromString(`\\` + server)
		level = 1
	}
	var (
		buf            *byte
		entries, total uint32
		resume         uint32
	)
	r, _, _ := procNetShareEnum.Call(uintptr(unsafe.Pointer(srv)), uintptr(level), uintptr(unsafe.Pointer(&buf)),
		uintptr(maxPreferredLength), uintptr(unsafe.Pointer(&entries)), uintptr(unsafe.Pointer(&total)), uintptr(unsafe.Pointer(&resume)))
	if buf != nil {
		defer windows.NetApiBufferFree(buf)
	}
	if r == uintptr(windows.ERROR_ACCESS_DENIED) && server == "" && level == 2 {
		return listLevel1Local() // not elevated (dev console): no paths, still names
	}
	if r != 0 && r != errMoreData {
		return nil, mapErr(syscall.Errno(r))
	}
	out := make([]Share, 0, entries)
	if level == 2 {
		items := unsafe.Slice((*shareInfo2)(unsafe.Pointer(buf)), entries)
		for _, it := range items {
			out = append(out, makeShare(it.Netname, it.Type, it.Remark, it.Path))
		}
	} else {
		items := unsafe.Slice((*shareInfo1)(unsafe.Pointer(buf)), entries)
		for _, it := range items {
			out = append(out, makeShare(it.Netname, it.Type, it.Remark, nil))
		}
	}
	return out, nil
}

func listLevel1Local() ([]Share, error) {
	var buf *byte
	var entries, total, resume uint32
	r, _, _ := procNetShareEnum.Call(0, 1, uintptr(unsafe.Pointer(&buf)), uintptr(maxPreferredLength),
		uintptr(unsafe.Pointer(&entries)), uintptr(unsafe.Pointer(&total)), uintptr(unsafe.Pointer(&resume)))
	if buf != nil {
		defer windows.NetApiBufferFree(buf)
	}
	if r != 0 && r != errMoreData {
		return nil, mapErr(syscall.Errno(r))
	}
	out := make([]Share, 0, entries)
	for _, it := range unsafe.Slice((*shareInfo1)(unsafe.Pointer(buf)), entries) {
		out = append(out, makeShare(it.Netname, it.Type, it.Remark, nil))
	}
	return out, nil
}

func makeShare(name *uint16, typ uint32, remark, path *uint16) Share {
	s := Share{
		Name:   windows.UTF16PtrToString(name),
		Remark: windows.UTF16PtrToString(remark),
		Path:   windows.UTF16PtrToString(path),
	}
	switch typ & stypeMask {
	case 0:
		s.Type = "disk"
	case 1:
		s.Type = "print"
	case 3:
		s.Type = "ipc"
	default:
		s.Type = "device"
	}
	n := len(s.Name)
	s.Admin = typ&stypeSpecial != 0 || (n > 0 && s.Name[n-1] == '$')
	return s
}

func mapErr(e syscall.Errno) error {
	switch e {
	case windows.ERROR_ACCESS_DENIED, 1326 /* logon failure */, 1385 /* logon type not granted */, 1907 /* password must change */ :
		return fmt.Errorf("%w (%v)", ErrAccessDenied, e)
	case windows.ERROR_BAD_NETPATH, 64 /* netname deleted */, 1231 /* network unreachable */, 1722 /* RPC server unavailable */, 2114:
		return fmt.Errorf("%w (%v)", ErrUnreachable, e)
	}
	return e
}

// validName rejects anything that is not a plain share name: no path
// separators, wildcards, drive colons or "..". It guards the open endpoint,
// whose input comes from the browser.
var validName = regexp.MustCompile(`^[^\\/:*?"<>|\x00-\x1f]{1,80}$`)

// ValidName reports whether s is safe to use as a share name.
func ValidName(s string) bool {
	return validName.MatchString(s) && s != "." && s != ".." && s[0] != ' ' && s[len(s)-1] != ' '
}

// UNC builds \\host or \\host\share for a validated name.
func UNC(host, share string) (string, error) {
	if share == "" {
		return `\\` + host, nil
	}
	if !ValidName(share) {
		return "", fmt.Errorf("invalid share name %q", share)
	}
	return `\\` + host + `\` + share, nil
}

// OpenInExplorer opens unc in Explorer on the interactive user's desktop, as
// that user — their credentials are the ones that matter for the share.
func OpenInExplorer(unc string) error {
	_, err := RunAsUser(filepath.Join(os.Getenv("SystemRoot"), "explorer.exe"), []string{unc}, false, true)
	return err
}

// RunAsUser runs app as the user signed in at the console. Under the
// service (session 0, SYSTEM) the user's token is borrowed from the active
// console session; in console mode the process simply starts. With wait it
// returns the exit code; visible=false hides any window.
func RunAsUser(app string, args []string, wait, visible bool) (uint32, error) {
	if os.Getenv("NETFIX_SERVICE") != "1" {
		cmd := exec.Command(app, args...)
		if !visible {
			cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
		}
		if !wait {
			return 0, cmd.Start()
		}
		err := cmd.Run()
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return uint32(ee.ExitCode()), nil
		}
		return 0, err
	}
	session := windows.WTSGetActiveConsoleSessionId()
	if session == 0xFFFFFFFF {
		return 0, ErrNoUser
	}
	var tok windows.Token
	if err := windows.WTSQueryUserToken(session, &tok); err != nil {
		return 0, fmt.Errorf("%w: %v", ErrNoUser, err)
	}
	defer tok.Close()
	var env *uint16
	if err := windows.CreateEnvironmentBlock(&env, tok, false); err != nil {
		return 0, fmt.Errorf("environment: %w", err)
	}
	defer windows.DestroyEnvironmentBlock(env)

	appPtr, _ := windows.UTF16PtrFromString(app)
	line := windows.EscapeArg(app)
	for _, a := range args {
		line += " " + windows.EscapeArg(a)
	}
	cmd, _ := windows.UTF16PtrFromString(line)
	desktop, _ := windows.UTF16PtrFromString(`winsta0\default`)
	si := windows.StartupInfo{Desktop: desktop}
	si.Cb = uint32(unsafe.Sizeof(si))
	flags := uint32(windows.CREATE_UNICODE_ENVIRONMENT)
	if !visible {
		si.Flags = windows.STARTF_USESHOWWINDOW
		si.ShowWindow = windows.SW_HIDE
		flags |= windows.CREATE_NO_WINDOW
	}
	var pi windows.ProcessInformation
	if err := windows.CreateProcessAsUser(tok, appPtr, cmd, nil, nil, false, flags, env, nil, &si, &pi); err != nil {
		return 0, fmt.Errorf("start %s: %w", filepath.Base(app), err)
	}
	defer windows.CloseHandle(pi.Process)
	windows.CloseHandle(pi.Thread)
	if !wait {
		return 0, nil
	}
	if _, err := windows.WaitForSingleObject(pi.Process, 30000); err != nil {
		return 0, err
	}
	var code uint32
	err := windows.GetExitCodeProcess(pi.Process, &code)
	return code, err
}

// ErrNoUser means nobody is signed in at the console right now.
var ErrNoUser = errors.New("no user is signed in at this computer")

// ConsoleSession is the session of whoever is signed in at the screen
// (0xFFFFFFFF if nobody) — a sign-out/sign-in changes it.
func ConsoleSession() uint32 { return windows.WTSGetActiveConsoleSessionId() }
