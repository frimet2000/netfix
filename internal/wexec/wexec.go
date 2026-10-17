// Package wexec runs Windows-specific commands (PowerShell, netsh, sc, ...)
// with timeouts and captures their output. Every remediation goes through
// here so it can be logged, dry-run and unit-tested.
package wexec

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"reflect"
	"strings"
	"time"
)

const powershell = "powershell.exe"

// Result of a single external command.
type Result struct {
	Cmd      string        `json:"cmd"`
	Stdout   string        `json:"stdout"`
	Stderr   string        `json:"stderr"`
	ExitCode int           `json:"exitCode"`
	Duration time.Duration `json:"duration"`
}

func (r Result) OK() bool { return r.ExitCode == 0 }

// PS runs a PowerShell script non-interactively with a profile-free session.
func PS(ctx context.Context, script string, timeout time.Duration) (Result, error) {
	return PSEnv(ctx, script, timeout, nil)
}

// PSEnv is PS with extra environment variables — the way to hand secrets
// (passwords) to a script without putting them on a command line.
func PSEnv(ctx context.Context, script string, timeout time.Duration, env []string) (Result, error) {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// Each flag must be its own argv entry, and the script goes in as
	// -EncodedCommand (UTF-16LE base64) so quotes, $ and braces survive
	// Windows command-line parsing untouched. UTF-8 output keeps Hebrew
	// adapter/share names intact.
	enc := base64Encode("try{[Console]::OutputEncoding=[Text.Encoding]::UTF8}catch{}; " + script)
	cmd := exec.CommandContext(ctx, powershell,
		"-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", enc)
	cmd.SysProcAttr = hideWindow()
	if len(env) > 0 {
		cmd.Env = append(os.Environ(), env...)
	}
	var out, errb bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errb

	start := time.Now()
	err := cmd.Run()
	res := Result{
		Cmd:      script,
		Stdout:   strings.TrimSpace(out.String()),
		Stderr:   strings.TrimSpace(errb.String()),
		Duration: time.Since(start),
	}
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			res.ExitCode = ee.ExitCode()
		} else {
			res.ExitCode = -1
		}
	}
	return res, nil
}

// PSJSON runs PowerShell and decodes a ConvertTo-Json payload into v.
func PSJSON(ctx context.Context, script string, timeout time.Duration, v any) error {
	res, err := PS(ctx, script, timeout)
	if err != nil {
		return err
	}
	out := res.Stdout
	if out == "" {
		return &CmdError{Result: res}
	}
	out = normalizeJSON(out, v)
	if err := json.Unmarshal([]byte(out), v); err != nil {
		return &CmdError{Result: res, Err: err}
	}
	return nil
}

// normalizeJSON fixes PowerShell's ConvertTo-Json quirk: a pipeline with a
// single item is emitted as a bare object, not a one-element array, so a
// slice target would fail to decode.
func normalizeJSON(out string, v any) string {
	rv := reflect.ValueOf(v)
	if rv.Kind() == reflect.Pointer && rv.Elem().Kind() == reflect.Slice && strings.HasPrefix(out, "{") {
		return "[" + out + "]"
	}
	return out
}

// PSBool evaluates a small PowerShell expression returning True/False.
func PSBool(ctx context.Context, expr string) bool {
	res, _ := PS(ctx, "if ("+expr+") { 'True' } else { 'False' }", 15*time.Second)
	return strings.TrimSpace(res.Stdout) == "True"
}

// CmdError carries the failing command output so callers can log it.
type CmdError struct {
	Result Result
	Err    error
}

func (e *CmdError) Error() string {
	if e.Err != nil {
		return "command failed: " + e.Err.Error() + " :: " + e.Result.Stderr
	}
	return "command failed (exit " + itoa(e.Result.ExitCode) + "): " + e.Result.Stderr
}

func itoa(i int) string {
	b, _ := json.Marshal(i)
	return string(b)
}

// User returns the current user name (domain-qualified when applicable).
func User() string {
	res, _ := PS(context.Background(), "[Environment]::UserName", 10*time.Second)
	if u := strings.TrimSpace(res.Stdout); u != "" {
		return u
	}
	return os.Getenv("USERNAME")
}

// IsAdmin reports whether the current process token is elevated.
func IsAdmin() bool {
	res, _ := PS(context.Background(),
		"([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)",
		15*time.Second)
	return strings.TrimSpace(res.Stdout) == "True"
}

// Elevated re-runs the same script through Start-Process -Verb RunAs when the
// process is not admin; used only for one-shot critical fixes.
func RunElevated(ctx context.Context, script string, timeout time.Duration) (Result, error) {
	if IsAdmin() {
		return PS(ctx, script, timeout)
	}
	enc := base64Encode(script)
	res, err := PS(ctx,
		"Start-Process powershell -Verb RunAs -ArgumentList '-NoProfile','-NonInteractive','-EncodedCommand','"+enc+"' -Wait",
		timeout)
	return res, err
}

func base64Encode(s string) string {
	utf16 := utf16LE(s)
	return stdBase64(utf16)
}

// HideFromDesktop returns whether this process was launched without a console
// (service context), mainly used to decide logging verbosity.
func IsServiceContext() bool {
	return os.Getenv("NETFIX_SERVICE") == "1"
}