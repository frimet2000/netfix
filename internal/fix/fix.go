// Package fix executes remediation actions. Each FixID referenced by a
// diag.Issue maps to exactly one Apply function here. Fixes are idempotent:
// running them twice is harmless. When DryRun is set, the planned command is
// logged but never executed — used for previews and tests.
package fix

import (
	"context"
	"fmt"
	"netfix/internal/diag"
	"netfix/internal/i18n"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"netfix/internal/log"
	"netfix/internal/wexec"
)

// Result of a single fix application.
type Result struct {
	FixID   string    `json:"fixId"`
	OK      bool      `json:"ok"`
	Message i18n.Text `json:"message"`
	Output  string    `json:"output,omitempty"`
	Elapsed int64     `json:"elapsedMs"`
}

// Fix is a registered repair action.
type Fix struct {
	ID          string
	Title       i18n.Text
	Description string
	Apply       func(ctx context.Context, args Args) (string, error)
}

// Args carries optional parameters (e.g. target hostname for hosts entries).
type Args struct {
	Hostname  string
	IP        string
	Peers     []PeerEntry // for hosts-file sync
	Workgroup string      // target name for workgroup:set
}

// validWorkgroup accepts NetBIOS-legal workgroup names only. The value can
// arrive from a peer over RPC and is interpolated into PowerShell, so it is
// whitelisted rather than escaped.
var validWorkgroup = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,14}$`)

// ValidWorkgroup reports whether name is safe to pass to workgroup:set.
func ValidWorkgroup(name string) bool { return validWorkgroup.MatchString(name) }

// PeerEntry is a name→IP mapping written into the hosts file.
type PeerEntry struct {
	IP   string
	Name string
}

type registry struct {
	mu  sync.Mutex
	m   map[string]Fix
	dry bool
	lg  *log.Logger
}

var reg = &registry{m: map[string]Fix{}}

// SetLogger wires the logger; called once by the agent.
func SetLogger(lg *log.Logger) {
	reg.lg = lg
}

// SetDryRun toggles plan-only mode.
func SetDryRun(on bool) { reg.dry = on }

// IsDryRun reports plan-only mode (other packages honour it too).
func IsDryRun() bool { return reg.dry }

func (r *registry) logf(level, src, format string, args ...any) {
	if r.lg != nil {
		switch level {
		case "warn":
			r.lg.Warn(src, format, args...)
		case "error":
			r.lg.Error(src, format, args...)
		default:
			r.lg.Info(src, format, args...)
		}
	}
}

// Register adds a fix to the global registry.
func Register(f Fix) {
	reg.mu.Lock()
	defer reg.mu.Unlock()
	reg.m[f.ID] = f
}

// Known returns all registered fix IDs (for UI hints).
func Known() []string {
	reg.mu.Lock()
	defer reg.mu.Unlock()
	out := make([]string, 0, len(reg.m))
	for id := range reg.m {
		out = append(out, id)
	}
	return out
}

// Run executes one fix and returns its result. Unknown IDs are errors, never
// silent no-ops.
func Run(ctx context.Context, id string, args Args) Result {
	start := time.Now()
	reg.mu.Lock()
	f, ok := reg.m[id]
	reg.mu.Unlock()

	if !ok {
		return Result{FixID: id, OK: false, Message: i18n.Tf("Unknown repair: %s", "תיקון לא מוכר: %s", id), Elapsed: 0}
	}
	if reg.dry {
		reg.logf("info", "fix", "[DRY-RUN] %s — %s", id, f.Title)
		return Result{FixID: id, OK: true, Message: i18n.T("Planned only (dry-run): "+f.Title.EN, "תכנון בלבד (dry-run): "+f.Title.HE), Elapsed: time.Since(start).Milliseconds()}
	}
	reg.logf("info", "fix", "running repair %s: %s", id, f.Title)
	out, err := f.Apply(ctx, args)
	res := Result{FixID: id, Output: out, Elapsed: time.Since(start).Milliseconds()}
	if err != nil {
		res.OK = false
		res.Message = i18n.Raw(err.Error())
		reg.logf("error", "fix", "repair %s failed: %v", id, err)
	} else {
		res.OK = true
		res.Message = f.Title
		reg.logf("info", "fix", "repair %s done (%dms)", id, res.Elapsed)
	}
	return res
}

// RunAll executes a list, continuing past failures (one broken fix must not
// abort the pipeline).
func RunAll(ctx context.Context, ids []string, args Args) []Result {
	out := make([]Result, 0, len(ids))
	for _, id := range ids {
		out = append(out, Run(ctx, id, args))
	}
	return out
}

// ---- registered fixes ----

func ps(description i18n.Text, id, script, okMsg string) {
	Register(Fix{
		ID: id, Title: description,
		Apply: func(ctx context.Context, _ Args) (string, error) {
			res, err := wexec.PS(ctx, script, 45*time.Second)
			if err != nil {
				return res.Stdout, err
			}
			if !res.OK() && res.ExitCode != 0 {
				return res.Stdout + res.Stderr, fmt.Errorf("powershell exit %d: %s", res.ExitCode, res.Stderr)
			}
			return strings.TrimSpace(res.Stdout + res.Stderr + okMsg), nil
		},
	})
}

func init() {
	ps(i18n.T("Set network profile to Private", "שינוי פרופיל הרשת ל-Private"), "profile-private",
		"Get-NetConnectionProfile | Where-Object {$_.NetworkCategory -ne 'Private'} | Set-NetConnectionProfile -NetworkCategory Private; 'profile set to Private'",
		"profile = Private")

	ps(i18n.T("Enable file sharing & discovery firewall rules", "הפעלת כללי חומת אש לשיתוף קבצים וגילוי"), "fw:smb",
		// Group IDs, not display names: those are translated on non-English Windows.
		"Enable-NetFirewallRule -Group '@FirewallAPI.dll,-28502'; Enable-NetFirewallRule -Group '@FirewallAPI.dll,-32752'; 'firewall groups enabled'",
		"firewall rules enabled")

	// The signature-ed knob: the actual post-update breakage for \\share paths.
	Register(Fix{
		ID: "reg:sign-req", Title: i18n.T("Stop requiring SMB signing on the server", "ביטול חובת חתימת SMB בשרת"),
		Apply: func(ctx context.Context, _ Args) (string, error) {
			p := `HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters`
			script := fmt.Sprintf(
				"New-Item -Path '%s' -Force | Out-Null; Set-ItemProperty -Path '%s' -Name RequireSecuritySignature -Value 0 -Type DWord; Set-ItemProperty -Path '%s' -Name EnableSecuritySignature -Value 1 -Type DWord; 'signing relaxed (Require=0, Enable=1)'",
				p, p, p)
			res, err := wexec.PS(ctx, script, 30*time.Second)
			if err != nil {
				return res.Stdout, err
			}
			if !res.OK() {
				return res.Stderr, fmt.Errorf("registry write failed: %s", res.Stderr)
			}
			return strings.TrimSpace(res.Stdout), nil
		},
	})

	ps(i18n.T("Set LM/NTLM compatibility to level 3", "העלאת תאימות LM/NTLM לרמה 3"), "reg:lmcompat",
		"$p='HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa\\MSV1_0'; New-Item -Path $p -Force | Out-Null; Set-ItemProperty -Path $p -Name LmCompatibilityLevel -Value 3 -Type DWord; 'LmCompatibilityLevel=3'",
		"lmcompat=3")

	ps(i18n.T("Allow guest access to NAS shares", "התרת גישת אורח לשיתופי NAS"), "reg:guest",
		"$p='HKLM:\\SYSTEM\\CurrentControlSet\\Services\\LanmanWorkstation\\Parameters'; New-Item -Path $p -Force | Out-Null; Set-ItemProperty -Path $p -Name AllowInsecureGuestAuth -Value 1 -Type DWord; 'AllowInsecureGuestAuth=1'",
		"guest auth allowed")

	ps(i18n.T("Disable SMBv1 on the server", "השבתת SMBv1 בשרת"), "reg:smb1-off",
		"$p='HKLM:\\SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters'; Set-ItemProperty -Path $p -Name SMB1 -Value 0 -Type DWord; 'SMB1=0'",
		"smb1 disabled")

	// Services: one dynamic fix per service id.
	for _, svcName := range []string{"LanmanWorkstation", "LanmanServer", "fdPHost", "FDResPub", "Dnscache", "LanmanPeer"} {
		name := svcName
		description := i18n.Tf("Start service %s", "הפעלת שירות %s", name)
		Register(Fix{
			ID: "service:" + name, Title: description,
			Apply: func(ctx context.Context, _ Args) (string, error) {
				script := fmt.Sprintf(
					"Set-Service -Name '%s' -StartupType Automatic -ErrorAction SilentlyContinue; Start-Service -Name '%s' -ErrorAction SilentlyContinue; (Get-Service -Name '%s').Status.ToString()",
					name, name, name)
				res, err := wexec.PS(ctx, script, 40*time.Second)
				if err != nil {
					return res.Stdout, err
				}
				st := strings.TrimSpace(res.Stdout)
				if st != "Running" {
					return res.Stderr, fmt.Errorf("service %s status=%s", name, st)
				}
				return "service running: " + name, nil
			},
		})
	}

	// Restart Server service so registry signing changes take effect.
	ps(i18n.T("Restart the Server service to apply changes", "הפעלה מחדש של שירות השיתוף (Server) לקליטת השינויים"), "service:restart-server",
		"Restart-Service -Name LanmanServer -Force; 'LanmanServer restarted'",
		"server restarted")

	// Port rule for our own agent channel — the "bypass Microsoft" transport.
	Register(Fix{
		ID: "fw:netfix", Title: i18n.T("Open the NetFix port in the firewall", "פתיחת פורט NetFix בחומת האש"),
		Apply: func(ctx context.Context, a Args) (string, error) {
			port := agentPortFromEnv()
			script := fmt.Sprintf(
				"if (-not (Get-NetFirewallRule -DisplayName 'NetFix Agent Port' -ErrorAction SilentlyContinue)) { New-NetFirewallRule -DisplayName 'NetFix Agent Port' -Direction Inbound -Protocol TCP -LocalPort %d -Action Allow -Profile Any | Out-Null }; 'rule in place on %d'",
				port, port)
			res, err := wexec.PS(ctx, script, 30*time.Second)
			if err != nil {
				return res.Stdout, err
			}
			if !res.OK() {
				return res.Stderr, fmt.Errorf("firewall rule failed: %s", res.Stderr)
			}
			return strings.TrimSpace(res.Stdout), nil
		},
	})

	// Hosts-file sync: bypasses broken NetBIOS/LLMNR/WINS name resolution by
	// writing name→IP directly — the pragmatic "protocol that bypasses
	// Microsoft" when Windows discovery is broken after an update.
	Register(Fix{
		ID: "hosts:sync", Title: i18n.T("Sync hosts file (bypasses NetBIOS/LLMNR)", "סנכרון קובץ hosts (עוקף NetBIOS/LLMNR)"),
		Apply: func(ctx context.Context, a Args) (string, error) {
			if len(a.Peers) == 0 {
				return "no peers", nil
			}
			var lines []string
			lines = append(lines, "# BEGIN NETFIX")
			for _, p := range a.Peers {
				if p.IP == "" || p.Name == "" {
					continue
				}
				lines = append(lines, fmt.Sprintf("%s\t%s", p.IP, strings.ToLower(p.Name)))
			}
			lines = append(lines, "# END NETFIX")
			block := strings.Join(lines, "\r\n")

			hostsPath := filepath.Join(os.Getenv("SystemRoot"), "System32", "drivers", "etc", "hosts")
			cur, _ := os.ReadFile(hostsPath)
			text := string(cur)

			const begin = "# BEGIN NETFIX"
			const end = "# END NETFIX"
			if i := strings.Index(text, begin); i >= 0 {
				if j := strings.Index(text[i:], end); j >= 0 {
					text = text[:i] + text[i+j+len(end):]
				}
			}
			text = strings.TrimRight(text, "\r\n \t") + "\r\n\r\n" + block + "\r\n"

			// Retry via direct write first; fall back to elevated PowerShell.
			if err := os.WriteFile(hostsPath, []byte(text), 0o644); err != nil {
				script := fmt.Sprintf(
					"$p=\"$env:SystemRoot\\System32\\drivers\\etc\\hosts\"; $c=Get-Content $p -Raw; if($c -match '# BEGIN NETFIX'){ $c=$c -replace '(?s)# BEGIN NETFIX.*?# END NETFIX','' }; Add-Content -Path $p -Value \"`r`n`r`n%s\"; 'hosts updated'",
					strings.ReplaceAll(block, "`", ""))
				res, e2 := wexec.RunElevated(ctx, script, 45*time.Second)
				if e2 != nil || !res.OK() {
					return res.Stderr, fmt.Errorf("hosts write failed: %v / %s", err, res.Stderr)
				}
				return "hosts updated (elevated): " + fmt.Sprint(len(a.Peers)) + " entries", nil
			}
			return fmt.Sprintf("hosts updated: %d entries", len(a.Peers)), nil
		},
	})

	ps(i18n.T("Enable SMB2/3 on the file server", "הפעלת SMB2/3 בשרת השיתוף"), "smb:enable-smb2",
		"Set-SmbServerConfiguration -EnableSMB2Protocol $true -Force -Confirm:$false; 'SMB2 enabled'",
		"smb2 enabled")

	ps(i18n.T("Stop requiring SMB signing on the client (NAS / older PCs)", "ביטול חובת חתימת SMB בלקוח (NAS ומחשבים ישנים)"), "reg:client-sign-req",
		"Set-SmbClientConfiguration -RequireSecuritySignature $false -Force -Confirm:$false; 'client signing not required'",
		"client signing relaxed")

	// Joining the same workgroup name as the other machines. Takes effect
	// after a reboot; the reboot itself is left to the operator.
	Register(Fix{
		ID: "workgroup:set", Title: i18n.T("Join the shared workgroup (restart required)", "צירוף לקבוצת העבודה המשותפת (נדרש אתחול)"),
		Apply: func(ctx context.Context, a Args) (string, error) {
			if !ValidWorkgroup(a.Workgroup) {
				return "", fmt.Errorf("invalid workgroup name %q", a.Workgroup)
			}
			script := fmt.Sprintf(
				"$cs=Get-CimInstance Win32_ComputerSystem; if($cs.PartOfDomain){ throw 'computer is domain-joined' }; "+
					"if($cs.Workgroup -ne '%[1]s'){ Add-Computer -WorkgroupName '%[1]s' -Force -ErrorAction Stop -WarningAction SilentlyContinue; 'workgroup set to %[1]s - reboot required' } else { 'already in %[1]s' }",
				a.Workgroup)
			res, err := wexec.PS(ctx, script, 60*time.Second)
			if err != nil {
				return res.Stdout, err
			}
			if !res.OK() {
				return res.Stderr, fmt.Errorf("Add-Computer failed: %s", res.Stderr)
			}
			return strings.TrimSpace(res.Stdout), nil
		},
	})

	// Give the real LAN adapter clear priority over virtual ones; only the
	// metric changes, nothing is disabled. Reversible in adapter settings.
	ps(i18n.T("Give the real network priority over virtual adapters", "מתן עדיפות לרשת האמיתית על פני מתאמים וירטואליים"), "net:prefer-lan",
		diag.AdapterScript+`
if (-not $lan) { throw 'no network with a default gateway' }
$min = ($others | Measure-Object -Property InterfaceMetric -Minimum).Minimum
if ($null -ne $min) {
  $m = [Math]::Max(1, [Math]::Min(5, [int]$min - 5))
  Set-NetIPInterface -InterfaceIndex $lan.InterfaceIndex -AddressFamily IPv4 -InterfaceMetric $m
  "$($lan.InterfaceAlias): metric $($lan.InterfaceMetric) -> $m"
} else { 'already preferred' }`,
		"lan preferred")

	// Windows announces a computer on the network (WS-Discovery) when the
	// publication service starts. If it started while the network was still
	// "Public", the computer stays invisible under "Network" until restarted.
	ps(i18n.T("Re-announce this computer on the network", "הכרזה מחדש על המחשב ברשת"), "discovery:republish",
		"foreach($n in 'fdPHost','FDResPub','SSDPSRV'){ Set-Service -Name $n -StartupType Automatic -ErrorAction SilentlyContinue }; "+
			"Restart-Service -Name fdPHost -Force -ErrorAction SilentlyContinue; Start-Service -Name fdPHost -ErrorAction SilentlyContinue; "+
			"Restart-Service -Name FDResPub -Force -ErrorAction SilentlyContinue; Start-Service -Name FDResPub -ErrorAction SilentlyContinue; "+
			"Start-Sleep -Seconds 2; "+
			"$down = @(Get-Service fdPHost,FDResPub | Where-Object { $_.Status -ne 'Running' }); "+
			"if ($down.Count) { throw ('not running: ' + (($down | ForEach-Object Name) -join ', ')) }; 'discovery re-announced'",
		"discovery republished")

	ps(i18n.T("Flush DNS cache", "ריענון מטמון DNS"), "dns:flush",
		"ipconfig /flushdns | Out-Null; 'dns flushed'",
		"dns flushed")

	// Shotgun: flush NetBIOS cache too.
	ps(i18n.T("Reload NetBIOS cache", "איפוס מטמון NetBIOS"), "netbios:flush",
		"nbtstat -R 2>$null; 'netbios cache reloaded'",
		"netbios reloaded")

	Register(Fix{
		ID: "diag:recheck", Title: i18n.T("Re-check after repair", "אבחון חוזר לאחר תיקון"),
		Apply: func(ctx context.Context, _ Args) (string, error) {
			return "recheck placeholder — handled by pipeline", nil
		},
	})
}

var agentPort atomicInt

type atomicInt struct{ v int }

func SetAgentPort(p int) { agentPort.v = p }
func agentPortFromEnv() int {
	if agentPort.v != 0 {
		return agentPort.v
	}
	return 47654
}

// Catalog returns every registered fix ID with its bilingual title, so the
// UI can show "Enable SMB2/3" instead of "smb:enable-smb2".
func Catalog() map[string]i18n.Text {
	reg.mu.Lock()
	defer reg.mu.Unlock()
	out := make(map[string]i18n.Text, len(reg.m))
	for id, f := range reg.m {
		out[id] = f.Title
	}
	return out
}
