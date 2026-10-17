// Package account manages the "NetFixShare" local user: one regular,
// non-admin account with the same random password on every NetFix computer,
// granted access to the shared folders, hidden from the sign-in screen, and
// remembered in each signed-in user's Credential Manager — so opening
// \\computer\folder never asks for a password, whatever kind of account
// (Microsoft account, PIN-only, local) people sign in to Windows with.
package account

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"time"

	"netfix/internal/fix"
	"netfix/internal/shares"
	"netfix/internal/wexec"
)

// User is the local account name on every computer.
const User = "NetFixShare"

// Logger matches the agent logger.
type Logger interface {
	Info(src, format string, args ...any)
	Warn(src, format string, args ...any)
}

// Characters chosen to satisfy any complexity policy while staying safe on a
// command line (no quotes, spaces, %, ^, &, |, <, >).
const (
	lower   = "abcdefghijkmnopqrstuvwxyz"
	upper   = "ABCDEFGHJKLMNPQRSTUVWXYZ"
	digits  = "23456789"
	symbols = "-_.!#@+="
)

// NewPassword returns a random 24-character password with every class.
func NewPassword() (string, error) {
	all := lower + upper + digits + symbols
	pick := func(set string) (byte, error) {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(set))))
		if err != nil {
			return 0, err
		}
		return set[n.Int64()], nil
	}
	b := make([]byte, 0, 24)
	for _, set := range []string{lower, upper, digits, symbols} {
		c, err := pick(set)
		if err != nil {
			return "", err
		}
		b = append(b, c)
	}
	for len(b) < 24 {
		c, err := pick(all)
		if err != nil {
			return "", err
		}
		b = append(b, c)
	}
	// shuffle so the class order is not predictable
	for i := len(b) - 1; i > 0; i-- {
		j, err := rand.Int(rand.Reader, big.NewInt(int64(i+1)))
		if err != nil {
			return "", err
		}
		b[i], b[j.Int64()] = b[j.Int64()], b[i]
	}
	return string(b), nil
}

// Fingerprint identifies a password without revealing it, so agents can
// tell whether a peer already has the current one.
func Fingerprint(password string) string {
	if password == "" {
		return ""
	}
	s := sha256.Sum256([]byte("netfix-share\n" + password))
	return hex.EncodeToString(s[:6])
}

// ValidPassword checks a password received from a peer before it is used.
func ValidPassword(p string) bool {
	if len(p) < 16 || len(p) > 64 {
		return false
	}
	for _, r := range p {
		if !strings.ContainsRune(lower+upper+digits+symbols, r) {
			return false
		}
	}
	return true
}

const ensureScript = `
$ErrorActionPreference = 'Stop'
$u = '` + User + `'
$pw = ConvertTo-SecureString $env:NETFIX_SHARE_PW -AsPlainText -Force
$x = Get-LocalUser -Name $u -ErrorAction SilentlyContinue
if ($x) {
  Set-LocalUser -Name $u -Password $pw -PasswordNeverExpires $true -UserMayChangePassword $false -AccountNeverExpires
  Enable-LocalUser -Name $u
} else {
  New-LocalUser -Name $u -Password $pw -PasswordNeverExpires -UserMayNotChangePassword -AccountNeverExpires -Description 'NetFix file sharing (network access only)' | Out-Null
}
# Regular user: in Users, never in Administrators (SIDs work in every language).
try { Add-LocalGroupMember -SID 'S-1-5-32-545' -Member $u -ErrorAction Stop } catch {}
try { Remove-LocalGroupMember -SID 'S-1-5-32-544' -Member $u -ErrorAction Stop } catch {}
# Hide from the sign-in screen.
$k = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList'
New-Item -Path $k -Force | Out-Null
New-ItemProperty -Path $k -Name $u -Value 0 -PropertyType DWord -Force | Out-Null
'ok'
`

// Grant gives the account "Change" (read/write) share permission on every
// ordinary folder share. File-system (NTFS) rights are left alone, so the
// account can do exactly what any regular local user may do with those
// files — private profile folders stay private.
const grantScript = `
$u = $env:COMPUTERNAME + '\` + User + `'
$n = 0
Get-SmbShare -ErrorAction SilentlyContinue | Where-Object { $_.Name.EndsWith('$') } | ForEach-Object {
  Revoke-SmbShareAccess -Name $_.Name -AccountName $u -Force -ErrorAction SilentlyContinue | Out-Null
}
Get-SmbShare -ErrorAction SilentlyContinue | Where-Object { -not $_.Special -and -not $_.Name.EndsWith('$') -and $_.ShareType -eq 'FileSystemDirectory' } | ForEach-Object {
  $has = Get-SmbShareAccess -Name $_.Name -ErrorAction SilentlyContinue | Where-Object { $_.AccountName -eq $u -and $_.AccessControlType -eq 'Allow' }
  if (-not $has) { Grant-SmbShareAccess -Name $_.Name -AccountName $u -AccessRight Change -Force -ErrorAction SilentlyContinue | Out-Null; $n++ }
}
"granted $n"
`

const removeScript = `
$u = '` + User + `'
$acct = $env:COMPUTERNAME + '\' + $u
Get-SmbShare -ErrorAction SilentlyContinue | Where-Object { -not $_.Special } | ForEach-Object {
  Revoke-SmbShareAccess -Name $_.Name -AccountName $acct -Force -ErrorAction SilentlyContinue | Out-Null
}
Remove-LocalUser -Name $u -ErrorAction SilentlyContinue
Remove-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList' -Name $u -ErrorAction SilentlyContinue
'removed'
`

// Ensure creates or updates the account with password and grants it the
// shares. Idempotent. Honours dry-run.
func Ensure(ctx context.Context, password string, lg Logger) error {
	if !ValidPassword(password) {
		return fmt.Errorf("refusing an invalid password")
	}
	if fix.IsDryRun() {
		lg.Info("account", "[DRY-RUN] would create/update local user %s and grant it the shares", User)
		return nil
	}
	res, err := wexec.PSEnv(ctx, ensureScript, 60*time.Second, []string{"NETFIX_SHARE_PW=" + password})
	if err != nil {
		return err
	}
	if !res.OK() || !strings.Contains(res.Stdout, "ok") {
		return fmt.Errorf("create user %s: %s", User, firstLine(res.Stderr))
	}
	lg.Info("account", "local user %s is in place (regular user, hidden from sign-in)", User)
	return Grant(ctx, lg)
}

// Grant (re)applies share permissions — called again periodically so new
// shares are covered too.
func Grant(ctx context.Context, lg Logger) error {
	if fix.IsDryRun() {
		return nil
	}
	res, err := wexec.PS(ctx, grantScript, 60*time.Second)
	if err != nil {
		return err
	}
	if s := strings.TrimSpace(res.Stdout); s != "" && s != "granted 0" {
		lg.Info("account", "share access for %s: %s", User, s)
	}
	return nil
}

// Remove deletes the account and its share permissions.
func Remove(ctx context.Context, lg Logger) error {
	if fix.IsDryRun() {
		lg.Info("account", "[DRY-RUN] would remove local user %s", User)
		return nil
	}
	res, err := wexec.PS(ctx, removeScript, 60*time.Second)
	if err != nil {
		return err
	}
	if !res.OK() {
		return fmt.Errorf("remove user %s: %s", User, firstLine(res.Stderr))
	}
	lg.Info("account", "local user %s removed", User)
	return nil
}

// Target is one way to reach a peer: its IP and/or computer name.
type Target struct {
	Host     string // what the user types after \\ (IP or name)
	Computer string // the peer's computer name, used as the account's domain
}

func cmdkey() string { return filepath.Join(os.Getenv("SystemRoot"), "System32", "cmdkey.exe") }

// StoreCredentials saves NetFixShare's login for every target in the
// Credential Manager of the user signed in at this computer, so Windows
// uses it automatically for \\target.
func StoreCredentials(targets []Target, password string, lg Logger) (int, error) {
	if fix.IsDryRun() {
		lg.Info("account", "[DRY-RUN] would store sharing credentials for %d targets", len(targets))
		return len(targets), nil
	}
	n := 0
	for _, t := range targets {
		dom := t.Computer
		if dom == "" {
			dom = t.Host
		}
		code, err := shares.RunAsUser(cmdkey(), []string{"/add:" + t.Host, "/user:" + dom + `\` + User, "/pass:" + password}, true, false)
		if err != nil {
			return n, err
		}
		if code != 0 {
			lg.Warn("account", "cmdkey for %s exited %d", t.Host, code)
			continue
		}
		n++
	}
	return n, nil
}

// DeleteCredentials removes stored logins for targets.
func DeleteCredentials(hosts []string, lg Logger) {
	if fix.IsDryRun() {
		return
	}
	for _, h := range hosts {
		_, _ = shares.RunAsUser(cmdkey(), []string{"/delete:" + h}, true, false)
	}
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	return s
}
