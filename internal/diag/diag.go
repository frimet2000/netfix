// Package diag inspects the local Windows configuration and produces a list
// of Issues. Every check is self-contained, reports evidence (the actual
// value or command output) and, when possible, references FixIDs that
// fix.go can execute.
package diag

import (
	"context"
	"fmt"
	"net"
	"netfix/internal/i18n"
	"strings"
	"time"

	"netfix/internal/smbprobe"
	"netfix/internal/wexec"
)

// Severity drives the UI color and ordering.
type Severity string

const (
	Critical Severity = "critical"
	Warn     Severity = "warn"
	InfoS    Severity = "info"
)

// Issue is a single detected problem.
type Issue struct {
	ID       string    `json:"id"`      // stable per machine+check
	Machine  string    `json:"machine"` // hostname
	Source   string    `json:"source"`  // local | remote:<peer>
	Title    i18n.Text `json:"title"`
	Detail   i18n.Text `json:"detail"`
	Severity Severity  `json:"severity"`
	Evidence string    `json:"evidence,omitempty"`
	Fixes    []string  `json:"fixes"`   // FixIDs to run
	AutoFix  bool      `json:"autoFix"` // safe to repair without asking? we auto-fix all anyway (user setting)
	Fixed    bool      `json:"fixed"`
	FixNote  string    `json:"fixNote,omitempty"`
}

// Snapshot is a machine's health summary after a diag run.
type Snapshot struct {
	Machine      string    `json:"machine"`
	Profile      string    `json:"profile"` // Private | Public | Domain
	Shares       []string  `json:"shares"`
	SMB445       string    `json:"smb445"` // listening | closed
	HostsEntries int       `json:"hostsEntries"`
	RecentKBs    []string  `json:"recentKBs"`
	Issues       []Issue   `json:"issues"`
	RunAt        time.Time `json:"runAt"`
	Workgroup    string    `json:"workgroup"`
	Domain       string    `json:"domain"`
	User         string    `json:"user"`
	Admin        bool      `json:"admin"`
	PartOfDomain bool      `json:"partOfDomain"`
}

// Runner executes diagnostics against the local machine.
type Runner struct {
	Hostname string
}

func NewRunner(host string) *Runner { return &Runner{Hostname: host} }

// RunFull executes all checks and returns a snapshot.
func (r *Runner) RunFull(ctx context.Context) Snapshot {
	snap := Snapshot{
		Machine: r.Hostname,
		RunAt:   time.Now(),
		Issues:  []Issue{},
		Shares:  []string{},
	}
	r.checkBasics(ctx, &snap)
	r.checkNetworkProfile(ctx, &snap)
	r.checkServices(ctx, &snap)
	r.checkFirewall(ctx, &snap)
	r.checkSMBRegistry(ctx, &snap)
	r.checkSMBConfig(ctx, &snap)
	r.checkAdapters(ctx, &snap)
	r.checkAccounts(ctx, &snap)
	r.checkLocalSMB(ctx, &snap)
	r.checkDNS(ctx, &snap)
	r.checkRecentUpdates(ctx, &snap)
	r.checkShares(ctx, &snap)
	return snap
}

func addIssue(s *Snapshot, iss Issue) {
	s.Issues = append(s.Issues, iss)
}

// checkBasics: workgroup/domain, user, elevation.
func (r *Runner) checkBasics(ctx context.Context, s *Snapshot) {
	var out struct {
		Name         string `json:"Name"`
		Workgroup    string `json:"Workgroup"`
		Domain       string `json:"Domain"`
		PartOfDomain bool   `json:"PartOfDomain"`
	}
	err := wexec.PSJSON(ctx,
		"Get-CimInstance Win32_ComputerSystem | Select-Object Name,Workgroup,Domain,PartOfDomain | ConvertTo-Json -Compress",
		15*time.Second, &out)
	if err == nil {
		if out.Workgroup != "" {
			s.Workgroup = out.Workgroup
		}
		if out.Domain != "" {
			s.Domain = out.Domain
		}
		s.PartOfDomain = out.PartOfDomain
		if out.PartOfDomain {
			addIssue(s, Issue{
				ID: "wg:domain", Machine: s.Machine, Source: "local",
				Title:    i18n.Tf("This computer is joined to domain %s, not a workgroup", "המחשב מצורף לדומיין %s ולא ל-WORKGROUP", out.Domain),
				Detail:   i18n.T("A domain computer authenticates against the domain. To share with workgroup computers, sign in with the other computer's user name and password, or have an administrator leave the domain.", "מחשב בדומיין משתמש באימות של הדומיין. כדי לשתף עם מחשבי ה-WORKGROUP צריך להתחבר עם שם משתמש וסיסמה של המחשב השני, או שמנהל יוציא אותו מהדומיין."),
				Severity: Warn,
				Evidence: "PartOfDomain = True",
				Fixes:    []string{},
			})
		}
	} else {
		s.Workgroup = "WORKGROUP"
	}
	s.User = wexec.User()
	s.Admin = wexec.IsAdmin()
}

// checkNetworkProfile: a Public profile silently blocks inbound SMB and
// discovery — the classic "after an update it stopped working" culprit.
func (r *Runner) checkNetworkProfile(ctx context.Context, s *Snapshot) {
	var rows []struct {
		NetworkCategory string
		InterfaceAlias  string
		Name            string
	}
	err := wexec.PSJSON(ctx,
		"Get-NetConnectionProfile | Select-Object Name,InterfaceAlias,@{n='NetworkCategory';e={$_.NetworkCategory.ToString()}} | ConvertTo-Json -Compress",
		15*time.Second, &rows)
	if err != nil || len(rows) == 0 {
		s.Profile = "unknown"
		if err != nil {
			addIssue(s, Issue{
				ID: "profile:query", Machine: s.Machine, Source: "local",
				Title:    i18n.T("Cannot read the network profile", "לא ניתן לקרוא את פרופיל הרשת"),
				Detail:   i18n.T("The network profile check failed — permissions may be missing.", "בדיקת פרופיל הרשת נכשלה — ייתכן שחסרות הרשאות."),
				Severity: Warn,
				Fixes:    []string{"profile-private"},
				AutoFix:  true,
			})
		}
		return
	}
	s.Profile = rows[0].NetworkCategory
	for _, row := range rows {
		if row.NetworkCategory != "Private" && row.NetworkCategory != "DomainAuthenticated" {
			addIssue(s, Issue{
				ID: "profile:" + row.InterfaceAlias, Machine: s.Machine, Source: "local",
				Title:    i18n.Tf("Network \"%s\" is set to %s", "פרופיל רשת \"%s\" מוגדר כ-%s", row.InterfaceAlias, row.NetworkCategory),
				Detail:   i18n.T("On a Public network Windows blocks sharing and discovery. This is the most common reason folders stop opening after an update.", "ברשת ציבורית Windows חוסם שיתוף וגילוי. זו הסיבה הנפוצה ביותר להפסקת גישה לתיקיות אחרי עדכון."),
				Severity: Critical,
				Evidence: "NetworkCategory = " + row.NetworkCategory,
				Fixes:    []string{"profile-private"},
				AutoFix:  true,
			})
		}
	}
}

// checkServices: the handful of services sharing depends on.
func (r *Runner) checkServices(ctx context.Context, s *Snapshot) {
	type svc struct {
		Name      string
		Status    string
		StartType string
	}
	var rows []svc
	err := wexec.PSJSON(ctx,
		"Get-Service -Name LanmanWorkstation,LanmanServer,LanmanPeer,fdPHost,FDResPub,Dnscache,Netlogon,Browser,RpcEptMapper,SSDPSRV,upnphost -ErrorAction SilentlyContinue | "+
			"Select-Object Name,@{n='Status';e={$_.Status.ToString()}},@{n='StartType';e={$_.StartType.ToString()}} | ConvertTo-Json -Compress",
		20*time.Second, &rows)
	if err != nil {
		return
	}
	required := map[string]i18n.Text{
		"LanmanWorkstation": i18n.T("File sharing client (Workstation) — opens \\\\other-computers", "לקוח שיתוף הקבצים (Workstation) — פתיחת \\\\מחשבים אחרים"),
		"LanmanServer":      i18n.T("File sharing server (Server) — publishes your folders", "שרת שיתוף הקבצים (Server) — פרסום התיקיות שלך"),
		"fdPHost":           i18n.T("Function Discovery Provider Host — finds computers on the network", "Function Discovery Provider Host — גילוי מחשבים ברשת"),
		"FDResPub":          i18n.T("Function Discovery Resource Publication — makes this computer visible", "Function Discovery Resource Publication — המחשב שלך נראה לאחרים"),
		"Dnscache":          i18n.T("DNS Client — resolves computer names", "מטמון DNS — פתרון שמות מחשבים"),
		"LanmanPeer":        i18n.T("Peering — local group sharing", "Peering — שיתוף בקבוצה מקומית"),
	}
	for _, sv := range rows {
		desc, needed := required[sv.Name]
		if !needed || desc.IsZero() {
			continue
		}
		if sv.StartType == "Disabled" {
			addIssue(s, Issue{
				ID: "svc:" + sv.Name, Machine: s.Machine, Source: "local",
				Title:    i18n.Tf("Service %s is disabled", "שירות %s מושבת", sv.Name),
				Detail:   desc,
				Severity: Critical,
				Evidence: "StartType = Disabled",
				Fixes:    []string{"service:" + sv.Name},
				AutoFix:  true,
			})
		} else if sv.Status != "Running" && (sv.Name == "LanmanWorkstation" || sv.Name == "LanmanServer") {
			addIssue(s, Issue{
				ID: "svc:" + sv.Name, Machine: s.Machine, Source: "local",
				Title:    i18n.Tf("Service %s is not running", "שירות %s לא פועל", sv.Name),
				Detail:   desc,
				Severity: Critical,
				Evidence: "Status = " + sv.Status,
				Fixes:    []string{"service:" + sv.Name},
				AutoFix:  true,
			})
		}
	}
}

// Firewall rule groups by resource ID: the display names ("Network
// Discovery", "File and Printer Sharing") are translated on non-English
// Windows, the IDs are not.
const (
	GroupFileSharing = "@FirewallAPI.dll,-28502"
	GroupDiscovery   = "@FirewallAPI.dll,-32752"
)

// checkFirewall: outbound/inbound rules for SMB and discovery.
func (r *Runner) checkFirewall(ctx context.Context, s *Snapshot) {
	var m []struct {
		DisplayName string
		Enabled     string
		Profile     string
	}
	// Re-query structured for group-level state we care about.
	_ = wexec.PSJSON(ctx,
		"Get-NetFirewallRule -Group '"+GroupFileSharing+"' -Direction Inbound -ErrorAction SilentlyContinue | Select-Object DisplayName,@{n='Enabled';e={$_.Enabled.ToString()}},@{n='Profile';e={$_.Profile.ToString()}} | ConvertTo-Json -Compress",
		25*time.Second, &m)

	enabledIn := false
	for _, rr := range m {
		if rr.Enabled == "True" && (rr.Profile == "Domain,Private,Public" || rr.Profile == "Any" || strings.Contains(rr.Profile, "Private")) {
			enabledIn = true
		}
	}
	if len(m) > 0 && !enabledIn {
		addIssue(s, Issue{
			ID: "fw:smb-in", Machine: s.Machine, Source: "local",
			Title:    i18n.T("File sharing firewall rules are off", "כללי חומת אש לשיתוף קבצים מושבתים"),
			Detail:   i18n.T("The \"File and Printer Sharing\" rules are disabled — other computers cannot open your folders.", "כללי \"File and Printer Sharing\" כבויים — מחשבים אחרים לא יוכלו לפתוח את התיקיות שלך."),
			Severity: Critical,
			Evidence: fmt.Sprintf("%d rules in group, none enabled for Private", len(m)),
			Fixes:    []string{"fw:smb"},
			AutoFix:  true,
		})
	}

	var nd []struct {
		Enabled string
		Profile string
	}
	_ = wexec.PSJSON(ctx,
		"Get-NetFirewallRule -Group '"+GroupDiscovery+"' -Direction Inbound -ErrorAction SilentlyContinue | Select-Object @{n='Enabled';e={$_.Enabled.ToString()}},@{n='Profile';e={$_.Profile.ToString()}} | ConvertTo-Json -Compress",
		25*time.Second, &nd)
	if len(nd) > 0 && !anyRuleEnabledForPrivate(nd) {
		addIssue(s, Issue{
			ID: "fw:discovery", Machine: s.Machine, Source: "local",
			Title:    i18n.T("Network Discovery is blocked by the firewall", "גילוי רשת (Network Discovery) חסום בחומת האש"),
			Detail:   i18n.T("This computer will not appear under Network for others, and will not see them — even if sharing itself works.", "המחשב לא יופיע ב\"רשת\" אצל אחרים ולא יראה אותם, גם אם השיתוף עצמו תקין."),
			Severity: Critical,
			Evidence: fmt.Sprintf("%d rules in group, none enabled for Private", len(nd)),
			Fixes:    []string{"fw:smb"},
			AutoFix:  true,
		})
	}

	// Our own port rule for the agent channel (bypass transport).
	var own []struct {
		Enabled string
	}
	_ = wexec.PSJSON(ctx,
		"Get-NetFirewallRule -DisplayName 'NetFix Agent*' -ErrorAction SilentlyContinue | Select-Object @{n='Enabled';e={$_.Enabled.ToString()}} | ConvertTo-Json -Compress",
		15*time.Second, &own)
	if len(own) == 0 {
		addIssue(s, Issue{
			ID: "fw:netfix-port", Machine: s.Machine, Source: "local",
			Title:    i18n.T("NetFix port is not open in the firewall", "פורט NetFix לא פתוח בחומת האש"),
			Detail:   i18n.T("Without it the other computer cannot talk to the agent here.", "בלעדיו המחשב השני לא יוכל לדבר עם הסוכן כאן."),
			Severity: Warn,
			Fixes:    []string{"fw:netfix"},
			AutoFix:  true,
		})
	}
}

// checkSMBRegistry: the post-update hardening knobs that break share access.
func (r *Runner) checkSMBRegistry(ctx context.Context, s *Snapshot) {
	type reg struct {
		Key   string `json:"key"`
		Name  string `json:"name"`
		Value any    `json:"value"`
	}
	var rows []reg
	_ = wexec.PSJSON(ctx,
		"$q=@();"+
			"$p='HKLM:\\SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters';"+
			"foreach($n in 'RequireSecuritySignature','EnableSecuritySignature','SMB1'){ $v=(Get-ItemProperty -Path $p -Name $n -ErrorAction SilentlyContinue).$n; if($null-ne$v){$q+=New-Object psobject -Property@{key='server';name=$n;value=$v}} };"+
			"$w='HKLM:\\SYSTEM\\CurrentControlSet\\Services\\LanmanWorkstation\\Parameters';"+
			"foreach($n in 'RequireSecuritySignature','EnableSecuritySignature','AllowInsecureGuestAuth'){ $v=(Get-ItemProperty -Path $w -Name $n -ErrorAction SilentlyContinue).$n; if($null-ne$v){$q+=New-Object psobject -Property@{key='workstation';name=$n;value=$v}} };"+
			"$l='HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa\\MSV1_0';"+
			"foreach($n in 'LmCompatibilityLevel','RestrictReceivingNTLMTraffic','RestrictSendingNTLMTraffic'){ $v=(Get-ItemProperty -Path $l -Name $n -ErrorAction SilentlyContinue).$n; if($null-ne$v){$q+=New-Object psobject -Property@{key='ntlm';name=$n;value=$v}} };"+
			"ConvertTo-Json -InputObject $q -Compress",
		25*time.Second, &rows)

	seen := map[string]any{}
	for _, rr := range rows {
		seen[rr.Key+"/"+rr.Name] = rr.Value
	}

	if v, ok := seen["server/RequireSecuritySignature"]; ok {
		if fv, isNum := v.(float64); isNum && fv == 1 {
			addIssue(s, Issue{
				ID: "reg:sign-req", Machine: s.Machine, Source: "local",
				Title: i18n.T("The server requires SMB signing", "השרת דורש חתימת SMB"),
				Detail: i18n.T("Fine between Windows computers — they all sign. Only very old PCs and some NAS/printers cannot connect. NetFix leaves this protection on.",
					"תקין בין מחשבי Windows — כולם חותמים. רק מחשבים ישנים מאוד וחלק ממכשירי NAS/מדפסות לא יצליחו להתחבר. NetFix משאיר את ההגנה הזו פעילה."),
				Severity: InfoS,
				Evidence: "HKLM\\...\\LanmanServer\\Parameters\\RequireSecuritySignature = 1",
				// Security hardening: reported, never switched off automatically.
				Fixes:   []string{},
				AutoFix: false,
			})
		}
	}
	if v, ok := seen["ntlm/LmCompatibilityLevel"]; ok {
		if fv, isNum := v.(float64); isNum && fv <= 1 {
			addIssue(s, Issue{
				ID: "reg:lmcompat", Machine: s.Machine, Source: "local",
				Title:    i18n.T("LM/NTLM compatibility level is too low", "רמת תאימות LM/NTLM נמוכה מדי"),
				Detail:   i18n.T("Windows 11 blocks old authentication methods; computers that only send LM will fail to authenticate.", "Windows 11 חוסם שיטות אימות ישנות; מחשבים ששולחים LM בלבד ייכשלו באימות."),
				Severity: Warn,
				Evidence: fmt.Sprintf("LmCompatibilityLevel = %v", v),
				Fixes:    []string{"reg:lmcompat"},
				AutoFix:  true,
			})
		}
	}
	if v, ok := seen["workstation/AllowInsecureGuestAuth"]; ok {
		if fv, isNum := v.(float64); isNum && fv == 0 {
			addIssue(s, Issue{
				ID: "reg:guest", Machine: s.Machine, Source: "local",
				Title:    i18n.T("Guest access is blocked in the sharing client", "גישת אורח חסומה בלקוח השיתוף"),
				Detail:   i18n.T("Shares that rely on guest access (NAS, printers) are refused with ACCESS_DENIED.", "שיתופים שדורשים גישת אורח (NAS, מדפסות) יידחו ב-ACCESS_DENIED."),
				Severity: Warn,
				Evidence: "AllowInsecureGuestAuth = 0",
				Fixes:    []string{"reg:guest"},
				AutoFix:  true,
			})
		}
	}
	if v, ok := seen["server/SMB1"]; ok {
		if fv, isNum := v.(float64); isNum && fv == 1 {
			addIssue(s, Issue{
				ID: "reg:smb1", Machine: s.Machine, Source: "local",
				Title:    i18n.T("SMBv1 is enabled on the server", "פרוטוקול SMBv1 מופעל בשרת"),
				Detail:   i18n.T("SMBv1 is obsolete and vulnerable. It does not block connections, but should be disabled unless an old device needs it.", "SMBv1 מיושן ופגיע. הוא לא חוסם חיבור, אבל כדאי להשבית אותו אם אין מכשיר ישן שזקוק לו."),
				Severity: InfoS,
				Evidence: "SMB1 = 1",
				Fixes:    []string{"reg:smb1-off"},
				AutoFix:  true,
			})
		}
	}
}

// checkLocalSMB: is anything listening on 445 locally.
func (r *Runner) checkLocalSMB(ctx context.Context, s *Snapshot) {
	res, err := net.DialTimeout("tcp", "127.0.0.1:445", 2*time.Second)
	if err != nil {
		s.SMB445 = "closed"
		addIssue(s, Issue{
			ID: "smb:local", Machine: s.Machine, Source: "local",
			Title:    i18n.T("Nothing is listening on SMB port 445", "אין שירות SMB מקשיב בפורט 445"),
			Detail:   i18n.T("The local file server is not running — other computers cannot see the folders here.", "שרת השיתוף המקומי לא פועל — מחשבים אחרים לא יוכלו לראות את התיקיות כאן."),
			Severity: Critical,
			Evidence: err.Error(),
			Fixes:    []string{"service:LanmanServer"},
			AutoFix:  true,
		})
		return
	}
	_ = res.Close()
	s.SMB445 = "listening"
}

// checkDNS: hosts file + NetBIOS name resolution for known peers is handled
// by the agent; here we only verify the machine's own name resolution basics.
func (r *Runner) checkDNS(ctx context.Context, s *Snapshot) {
	var n int
	_ = wexec.PSJSON(ctx,
		"(Get-Content \"$env:SystemRoot\\System32\\drivers\\etc\\hosts\" -ErrorAction SilentlyContinue | Where-Object { $_ -match 'netfix|#' }).Count | ConvertTo-Json -Compress",
		10*time.Second, &n)
	entries := 0
	switch t := any(n).(type) {
	case float64:
		entries = int(t)
	case int:
		entries = t
	}
	s.HostsEntries = entries
}

// checkRecentUpdates: correlate the failure with the last installed KBs.
func (r *Runner) checkRecentUpdates(ctx context.Context, s *Snapshot) {
	var rows []struct {
		HotFixID    string
		Description string
		InstalledOn string
	}
	_ = wexec.PSJSON(ctx,
		"Get-HotFix -ErrorAction SilentlyContinue | Sort-Object InstalledOn -Descending | Select-Object -First 5 HotFixID,Description,@{n='InstalledOn';e={ if($_.InstalledOn){ $_.InstalledOn.ToString('yyyy-MM-dd') } }} | ConvertTo-Json -Compress",
		30*time.Second, &rows)
	for _, kb := range rows {
		tag := kb.HotFixID
		if tag == "" {
			tag = "KB?"
		}
		s.RecentKBs = append(s.RecentKBs, fmt.Sprintf("%s (%s)", tag, kb.InstalledOn))
	}
}

// checkShares: what is currently shared here.
func (r *Runner) checkShares(ctx context.Context, s *Snapshot) {
	var rows []struct {
		Name string
		Path string
	}
	_ = wexec.PSJSON(ctx,
		"Get-SmbShare -ErrorAction SilentlyContinue | Select-Object Name,Path | ConvertTo-Json -Compress",
		15*time.Second, &rows)
	userShares := 0
	for _, sh := range rows {
		s.Shares = append(s.Shares, fmt.Sprintf("%s -> %s", sh.Name, sh.Path))
		if !strings.HasSuffix(sh.Name, "$") {
			userShares++
		}
	}
	if userShares == 0 {
		addIssue(s, Issue{
			ID: "shares:none", Machine: s.Machine, Source: "local",
			Title:    i18n.T("This computer shares no folders", "המחשב לא משתף אף תיקייה"),
			Detail:   i18n.T("It can appear on the network, but opening it shows nothing — no folder is shared (Properties → Sharing → Advanced Sharing).", "המחשב יכול להיראות ברשת, אבל בלחיצה עליו לא יופיע כלום — אין תיקייה משותפת (מאפיינים ← שיתוף ← שיתוף מתקדם)."),
			Severity: InfoS,
			Evidence: fmt.Sprintf("%d system ($) shares only", len(rows)),
			Fixes:    []string{},
		})
	}
}

func anyRuleEnabledForPrivate(rules []struct {
	Enabled string
	Profile string
}) bool {
	for _, r := range rules {
		if r.Enabled == "True" && (r.Profile == "Any" || strings.Contains(r.Profile, "Private")) {
			return true
		}
	}
	return false
}

// checkSMBConfig: protocol-level switches that make a visible machine refuse
// connections — SMB2 turned off on the server, or the client demanding
// signatures (Windows 11 24H2 default) from devices that cannot sign.
func (r *Runner) checkSMBConfig(ctx context.Context, s *Snapshot) {
	var c struct {
		SMB2       *bool `json:"smb2"`
		ClientSign *bool `json:"clientSign"`
	}
	if err := wexec.PSJSON(ctx,
		"$sv=Get-SmbServerConfiguration -ErrorAction SilentlyContinue; $cl=Get-SmbClientConfiguration -ErrorAction SilentlyContinue; "+
			"[pscustomobject]@{smb2=$sv.EnableSMB2Protocol; clientSign=$cl.RequireSecuritySignature} | ConvertTo-Json -Compress",
		25*time.Second, &c); err != nil {
		return
	}
	if c.SMB2 != nil && !*c.SMB2 {
		addIssue(s, Issue{
			ID: "smb:smb2-off", Machine: s.Machine, Source: "local",
			Title:    i18n.T("SMB2/3 is turned off on the file server", "פרוטוקול SMB2/3 כבוי בשרת השיתוף"),
			Detail:   i18n.T("The computer shows on the network but every folder fails to open — modern Windows only speaks SMB2/3.", "המחשב נראה ברשת אבל כל ניסיון לפתוח ממנו תיקייה נכשל — Windows מודרני מדבר רק SMB2/3."),
			Severity: Critical,
			Evidence: "EnableSMB2Protocol = False",
			Fixes:    []string{"smb:enable-smb2"},
			AutoFix:  true,
		})
	}
	if c.ClientSign != nil && *c.ClientSign {
		addIssue(s, Issue{
			ID: "reg:client-sign-req", Machine: s.Machine, Source: "local",
			Title: i18n.T("The sharing client requires SMB signing (Windows 11 24H2 default)", "לקוח השיתוף דורש חתימת SMB (ברירת מחדל ב-Windows 11 24H2)"),
			Detail: i18n.T("Fine with Windows computers. Older NAS boxes and printers that cannot sign will show on the network but not open. NetFix leaves this protection on.",
				"תקין מול מחשבי Windows. מכשירי NAS ומדפסות ישנים שלא חותמים יופיעו ברשת אבל לא ייפתחו. NetFix משאיר את ההגנה הזו פעילה."),
			Severity: InfoS,
			Evidence: "SmbClient RequireSecuritySignature = True",
			Fixes:    []string{},
			AutoFix:  false,
		})
	}
}

// checkAccounts: Windows refuses network logons to accounts with an empty
// password (LimitBlankPasswordUse=1) — the classic "I see the PC but it keeps
// asking for a password / access denied". Only reported, never auto-changed:
// the right fix is setting a password, not weakening the policy.
func (r *Runner) checkAccounts(ctx context.Context, s *Snapshot) {
	var rows []struct {
		Name string
	}
	_ = wexec.PSJSON(ctx,
		"$lim=(Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa' -Name LimitBlankPasswordUse -ErrorAction SilentlyContinue).LimitBlankPasswordUse; "+
			"if($lim -ne 0){ Get-LocalUser -ErrorAction SilentlyContinue | Where-Object { $_.Enabled -and $null -eq $_.PasswordLastSet } | Select-Object Name | ConvertTo-Json -Compress }",
		20*time.Second, &rows)
	if len(rows) == 0 {
		return
	}
	names := make([]string, 0, len(rows))
	for _, u := range rows {
		names = append(names, u.Name)
	}
	addIssue(s, Issue{
		ID: "auth:blank-password", Machine: s.Machine, Source: "local",
		Title:    i18n.T("Active users without a password — they cannot sign in over the network", "יש משתמשים פעילים בלי סיסמה — אי אפשר להתחבר אליהם מהרשת"),
		Detail:   i18n.T("Windows refuses network sign-in to accounts with no password. The computer is visible, but folder access is denied. Set a password, then sign in from the other computer with the same name and password.", "Windows חוסם כניסה מהרשת לחשבון ללא סיסמה. המחשב ייראה ברשת, אבל הגישה לתיקיות תידחה. יש להגדיר סיסמה למשתמש, ובמחשב השני להתחבר עם אותו שם וסיסמה."),
		Severity: Warn,
		Evidence: "Users: " + strings.Join(names, ", "),
		Fixes:    []string{},
	})
}

// AdapterScript finds the LAN adapter (the one carrying the default route)
// and the other connected adapters whose priority (metric) is equal or
// better. Shared with the repair so both judge the same way.
const AdapterScript = `$gw = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -AddressFamily IPv4 -ErrorAction SilentlyContinue | Sort-Object { $_.RouteMetric + (Get-NetIPInterface -InterfaceIndex $_.InterfaceIndex -AddressFamily IPv4).InterfaceMetric } | Select-Object -First 1
$lan = if ($gw) { Get-NetIPInterface -InterfaceIndex $gw.InterfaceIndex -AddressFamily IPv4 } else { $null }
$others = @(); if ($lan) { $others = @(Get-NetIPInterface -AddressFamily IPv4 -ConnectionState Connected | Where-Object { $_.InterfaceIndex -ne $lan.InterfaceIndex -and $_.InterfaceAlias -notlike 'Loopback*' -and $_.InterfaceMetric -le $lan.InterfaceMetric }) }`

// checkAdapters: virtual adapters (VirtualBox, VMware, Hyper-V, VPN) with the
// same or better priority than the real network make Windows send its
// network announcements out the wrong adapter — the computer then works by
// name but is missing under "Network" on the other computers.
func (r *Runner) checkAdapters(ctx context.Context, s *Snapshot) {
	var out struct {
		Lan    string   `json:"lan"`
		Metric int      `json:"metric"`
		Others []string `json:"others"`
	}
	if err := wexec.PSJSON(ctx, AdapterScript+`
[pscustomobject]@{ lan = $lan.InterfaceAlias; metric = [int]$lan.InterfaceMetric; others = @($others | ForEach-Object { $_.InterfaceAlias + ' (' + $_.InterfaceMetric + ')' }) } | ConvertTo-Json -Compress`,
		25*time.Second, &out); err != nil || out.Lan == "" || len(out.Others) == 0 {
		return
	}
	addIssue(s, Issue{
		ID: "net:adapter-priority", Machine: s.Machine, Source: "local",
		Title: i18n.T("Virtual network adapters compete with the real network",
			"מתאמי רשת וירטואליים מתחרים ברשת האמיתית"),
		Detail: i18n.T("Adapters such as VirtualBox, VMware, Hyper-V or a VPN have the same or higher priority as the real network, so Windows may announce this computer on the wrong one. It then opens by name but is missing under \"Network\" on the other computers.",
			"מתאמים כמו VirtualBox,‏ VMware,‏ Hyper-V או VPN מקבלים עדיפות שווה או גבוהה מהרשת האמיתית, ולכן Windows עלול להכריז על המחשב במתאם הלא נכון. המחשב נפתח לפי שם, אבל לא מופיע ב\"רשת\" של המחשבים האחרים."),
		Severity: Warn,
		Evidence: fmt.Sprintf("%s (%d) vs %s", out.Lan, out.Metric, strings.Join(out.Others, ", ")),
		Fixes:    []string{"net:prefer-lan", "discovery:republish"},
		AutoFix:  true,
	})
}

// ProbeTarget probes SMB on a remote machine from here.
func ProbeTarget(ctx context.Context, addr string) smbprobe.Result {
	return smbprobe.Probe(ctx, addr, 3*time.Second)
}
