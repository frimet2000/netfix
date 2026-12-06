// The connect pipeline: the "Repair" button. It runs
// diagnostics on both machines, probes SMB in both directions, applies fixes
// on each side over the peer channel (or locally), re-probes and reports a
// verified result.
package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"time"

	"netfix/internal/diag"
	"netfix/internal/fix"
	"netfix/internal/i18n"
	"netfix/internal/smbprobe"
	"netfix/internal/wsd"
)

type pipeCtxKey int

const dryRunKey pipeCtxKey = 0

// PipelineSnapshot returns the current pipeline state for the UI.
func (a *Agent) PipelineSnapshot() PipelineRun {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.pipeline
}

func (a *Agent) setStep(key, status string, detail i18n.Text) {
	a.mu.Lock()
	for i := range a.pipeline.Steps {
		if a.pipeline.Steps[i].Key == key {
			a.pipeline.Steps[i].Status = status
			a.pipeline.Steps[i].Detail = detail
			a.pipeline.Steps[i].At = time.Now().UnixMilli()
		}
	}
	snap := a.pipeline
	a.mu.Unlock()
	a.Bus.Publish("pipeline", snap)
}

var noText i18n.Text

func (a *Agent) addFixResults(rs []fix.Result) {
	a.mu.Lock()
	a.pipeline.Fixes = append(a.pipeline.Fixes, rs...)
	snap := a.pipeline
	a.mu.Unlock()
	a.Bus.Publish("pipeline", snap)
}

// pipelineSteps is the fixed plan shown in the UI.
func pipelineSteps() []PipelineStep {
	step := func(key, en, he string) PipelineStep {
		return PipelineStep{Key: key, Title: i18n.T(en, he), Status: "pending"}
	}
	return []PipelineStep{
		step("local-diag", "Diagnose this computer", "אבחון המחשב הזה"),
		step("reach", "Reach the other computer", "בדיקת הגעה למחשב השני"),
		step("remote-diag", "Diagnose the other computer", "אבחון המחשב השני"),
		step("probe-a", "SMB inbound test", "בדיקת SMB נכנסת"),
		step("probe-b", "SMB outbound test", "בדיקת SMB יוצאת"),
		step("fix-local", "Repair this computer", "תיקון המחשב הזה"),
		step("fix-remote", "Repair the other computer", "תיקון המחשב השני"),
		step("hosts", "Sync name resolution", "סנכרון פתרון שמות"),
		step("visible", "Visible in Windows' Network view", "מופיע ב\"רשת\" של Windows"),
		step("account", "Sharing account (no password prompt)", "חשבון שיתוף (בלי בקשת סיסמה)"),
		step("verify", "Verify the path", "אימות סופי של הנתיב"),
	}
}

// startPipeline resets the live pipeline state for targetIP; false when a
// run is already in progress.
func (a *Agent) startPipeline(targetIP string) bool {
	a.mu.Lock()
	if a.pipeline.Running {
		a.mu.Unlock()
		a.Lg.Warn("pipe", "pipeline already running — ignoring repeated request")
		return false
	}
	a.pipeline = PipelineRun{
		Running: true,
		Target:  targetIP,
		Started: time.Now().UnixMilli(),
		Steps:   pipelineSteps(),
		Fixes:   []fix.Result{},
	}
	a.mu.Unlock()
	a.Bus.Publish("pipeline", a.PipelineSnapshot())
	return true
}

// Connect runs the pipeline against one machine ("" = first configured peer).
func (a *Agent) Connect(ctx context.Context, targetIP string) {
	if a.startPipeline(targetIP) {
		go a.runPipeline(ctx, targetIP)
	}
}

// ConnectAll repairs every machine that joined (configured or discovered
// peers), one after another, so a single click fixes the whole workgroup.
func (a *Agent) ConnectAll(ctx context.Context) {
	peers := a.Cfg.SnapshotPeers()
	if len(peers) == 0 {
		a.Lg.Warn("pipe", "no computers joined yet — run a scan or add one by IP")
		return
	}
	go func() {
		for _, p := range peers {
			if p.IP == "" || p.IP == a.selfIP() || ctx.Err() != nil {
				continue
			}
			if !a.startPipeline(p.IP) {
				return
			}
			a.runPipeline(ctx, p.IP)
		}
		a.Lg.Info("pipe", "repair-all finished (%d computers)", len(peers))
	}()
}

func (a *Agent) runPipeline(ctx context.Context, targetIP string) {
	defer func() {
		a.mu.Lock()
		a.pipeline.Running = false
		a.pipeline.Done = time.Now().UnixMilli()
		snap := a.pipeline
		a.mu.Unlock()
		a.Bus.Publish("pipeline", snap)
	}()

	// Resolve target: explicit IP, else first configured peer.
	if targetIP == "" {
		for _, p := range a.Cfg.SnapshotPeers() {
			if p.IP != "" {
				targetIP = p.IP
				break
			}
		}
	}
	if targetIP == "" {
		a.setStep("reach", "failed", i18n.T("No target computer configured", "לא הוגדר מחשב יעד"))
		a.Lg.Error("pipe", "no target — no computers joined")
		return
	}
	a.mu.Lock()
	a.pipeline.Target = targetIP
	a.mu.Unlock()

	a.Lg.Info("pipe", "starting connect pipeline to %s", targetIP)
	noChannel := i18n.T("No NetFix channel", "אין ערוץ תקשור")

	// 1. Local diagnostics.
	a.setStep("local-diag", "running", noText)
	localSnap := a.RunLocalDiag(ctx)
	localIssues := localSnap.Issues
	a.setStep("local-diag", "done", i18n.Tf("%d issues found", "%d בעיות נמצאו", len(localIssues)))

	// 2. Reach the peer over our own bypass channel.
	a.setStep("reach", "running", noText)
	peerPort := a.portFor(targetIP)
	var cl peerClient
	clDial, err := a.dialPeer(ctx, targetIP, peerPort)
	if err != nil {
		a.setStep("reach", "failed", i18n.Raw(err.Error()))
		a.Lg.Warn("pipe", "NetFix channel to %s failed: %v — continuing with local checks only", targetIP, err)
	} else {
		// cl is the pooled connection shared with the heartbeat: closing it
		// here made the next ping fail and flagged the peer offline.
		cl = clDial
		a.setStep("reach", "done", i18n.Tf("Channel up (port %s)", "ערוץ תקשור פעיל (פורט %s)", peerPort))
	}

	// 3. Remote diagnostics over the bypass channel.
	remoteIssues := []diag.Issue{}
	var remoteSnap *diag.Snapshot
	if cl != nil {
		a.setStep("remote-diag", "running", noText)
		hbCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
		var snapRes diag.Snapshot
		err := cl.call(hbCtx, "diag.run", nil, &snapRes)
		cancel()
		if err != nil {
			a.setStep("remote-diag", "failed", i18n.Raw(err.Error()))
			a.Lg.Warn("pipe", "remote diagnostics failed: %v", err)
		} else {
			remoteSnap = &snapRes
			remoteIssues = snapRes.Issues
			if iss, ok := workgroupMismatch(localSnap, snapRes); ok {
				remoteIssues = append(remoteIssues, iss)
			}
			a.upsertMachine(targetIP, func(m *MachineState) {
				m.Snapshot = remoteSnap
				m.Issues = remoteIssues
				m.Online = true
			})
			a.setStep("remote-diag", "done", i18n.Tf("%d issues on the other computer", "%d בעיות במחשב השני", len(remoteIssues)))
		}
	} else {
		a.setStep("remote-diag", "failed", noChannel)
	}

	// 4+5. SMB probes: from here to there and (over the peer channel) from
	// there back to here — each direction tests a different firewall wall.
	a.setStep("probe-b", "running", noText)
	probeOut := smbprobe.Probe(ctx, net.JoinHostPort(targetIP, "445"), 3*time.Second)
	a.upsertMachine(targetIP, func(m *MachineState) {
		m.SMB = &probeOut
		m.Reachability = probeOut.Class
	})
	if probeOut.Reachable {
		sign := signingText(probeOut.SigningRequired)
		a.setStep("probe-b", "done", i18n.T(
			fmt.Sprintf("SMB %s, %s (%d ms)", probeOut.Dialect, sign.EN, probeOut.LatencyMs),
			fmt.Sprintf("SMB %s, %s (%d ms)", probeOut.Dialect, sign.HE, probeOut.LatencyMs)))
	} else {
		a.setStep("probe-b", "failed", i18n.Raw("Port 445: "+probeOut.Class+" — "+probeOut.Error))
	}

	a.setStep("probe-a", "running", noText)
	var inbound smbprobe.Result // SMB from the far side into this machine
	if cl != nil {
		hbCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		err := cl.call(hbCtx, "probe.ask", map[string]string{"target": net.JoinHostPort(a.selfIP(), "445")}, &inbound)
		cancel()
		if err != nil {
			a.setStep("probe-a", "failed", i18n.Raw(err.Error()))
		} else if inbound.Reachable {
			a.setStep("probe-a", "done", i18n.Tf("Inbound SMB %s (%dms)", "נכנס: SMB %s (%dms)", inbound.Dialect, inbound.LatencyMs))
		} else {
			a.setStep("probe-a", "failed", i18n.Raw("Inbound: "+inbound.Class+" — "+inbound.Error))
		}
	} else {
		a.setStep("probe-a", "failed", noChannel)
	}

	// 6. Fix local issues (union of issues found by local diag + failures in
	// the probes above).
	a.setStep("fix-local", "running", noText)
	localFixIDs := append(collectFixIDs(localIssues, inbound), "discovery:republish")
	if len(localFixIDs) == 0 {
		a.setStep("fix-local", "done", i18n.T("Nothing to repair here", "אין מה לתקן כאן"))
	} else {
		results := fix.RunAll(ctx, localFixIDs, fix.Args{Peers: a.hostsEntries(targetIP)})
		a.addFixResults(results)
		a.setStep("fix-local", fixStatus(results), fixSummary(results))
	}

	// 7. Fix remote issues via the peer channel.
	a.setStep("fix-remote", "running", noText)
	if cl == nil {
		a.setStep("fix-remote", "failed", i18n.T("No NetFix channel — run again when it is back", "אין ערוץ תקשור — הפעל שוב כשיחזור"))
	} else {
		// The far side's server is what our outbound probe hit.
		remoteIDs := append(collectFixIDs(remoteIssues, probeOut), "discovery:republish")
		if len(remoteIDs) == 0 {
			a.setStep("fix-remote", "done", i18n.T("Nothing to repair there", "אין מה לתקן שם"))
		} else {
			hbCtx, cancel := context.WithTimeout(ctx, 120*time.Second)
			var remoteResults []fix.Result
			err := cl.call(hbCtx, "fix.run", map[string]any{
				"ids": remoteIDs,
				"args": fix.Args{
					Peers:     a.hostsEntries(a.selfIP(), targetIP),
					Workgroup: localSnap.Workgroup,
				},
			}, &remoteResults)
			cancel()
			if err != nil {
				a.setStep("fix-remote", "failed", i18n.Raw(err.Error()))
			} else {
				a.addFixResults(remoteResults)
				a.setStep("fix-remote", fixStatus(remoteResults), fixSummary(remoteResults))
			}
		}
	}

	// 8. Hosts sync on both sides (name resolution bypass).
	a.setStep("hosts", "running", noText)
	hostsSelf := fix.Run(ctx, "hosts:sync", fix.Args{Peers: a.hostsEntries(targetIP)})
	a.addFixResults([]fix.Result{hostsSelf})
	if cl != nil {
		hbCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		var remoteHosts []fix.Result
		// The remote side needs name→IP for *this* machine.
		err := cl.call(hbCtx, "fix.run", map[string]any{
			"ids":  []string{"hosts:sync"},
			"args": fix.Args{Peers: []fix.PeerEntry{{IP: a.selfIP(), Name: a.Cfg.NodeName}}},
		}, &remoteHosts)
		cancel()
		if err != nil {
			a.setStep("hosts", "failed", i18n.Raw(err.Error()))
		} else {
			a.addFixResults(remoteHosts)
			a.setStep("hosts", "done", i18n.T("Both sides updated", "שני הצדדים מעודכנים"))
		}
	} else {
		a.setStep("hosts", fixStatus([]fix.Result{hostsSelf}), hostsSelf.Message)
	}

	// 9. Visibility: can each computer see the other under "Network"?
	// Asked of the far side, because a computer may not answer its own probe.
	a.checkVisibility(ctx, cl, targetIP)

	// 10. Sharing account: folders open without a password prompt (also for
	// Microsoft-account / PIN sign-ins). Runs after every step that uses cl:
	// the first setup pairs the channel, which re-dials pooled connections.
	a.setStep("account", "running", noText)
	if ok, detail := a.RepairAccount(ctx, targetIP, cl != nil); ok {
		a.setStep("account", "done", detail)
	} else {
		a.setStep("account", "failed", detail)
	}

	// 11. Final verification: re-probe after fixes.
	a.setStep("verify", "running", noText)
	time.Sleep(1500 * time.Millisecond) // let services settle
	final := smbprobe.Probe(ctx, net.JoinHostPort(targetIP, "445"), 3*time.Second)
	a.upsertMachine(targetIP, func(m *MachineState) {
		m.SMB = &final
		m.Reachability = final.Class
	})

	var summary i18n.Text
	switch {
	case final.Reachable:
		sign := signingText(final.SigningRequired)
		summary = i18n.T(
			fmt.Sprintf("Path works: SMB %s, %s, %d ms", final.Dialect, sign.EN, final.LatencyMs),
			fmt.Sprintf("הנתיב עובד — SMB %s, %s, %d ms", final.Dialect, sign.HE, final.LatencyMs))
	case cl == nil:
		summary = i18n.T("Could not verify — no NetFix channel to the other computer", "לא ניתן היה לאמת — אין ערוץ תקשור למחשב השני")
	default:
		summary = i18n.Tf("Still blocked: %s (%s) — check the firewall on the other side",
			"עדיין חסום: %s (%s) — בדוק חומת אש בצד השני", final.Class, final.Error)
	}
	a.mu.Lock()
	a.pipeline.Verified = final.Reachable
	a.pipeline.Summary = summary
	a.mu.Unlock()
	if final.Reachable {
		a.setStep("verify", "done", summary)
	} else {
		a.setStep("verify", "failed", summary)
	}
	a.Lg.Info("pipe", "pipeline finished: %s", summary)
}

// workgroupMismatch flags a peer whose workgroup name differs from ours —
// Windows only lists machines of the same workgroup together in "Network".
func workgroupMismatch(local, remote diag.Snapshot) (diag.Issue, bool) {
	if remote.PartOfDomain || local.PartOfDomain || local.Workgroup == "" || remote.Workgroup == "" ||
		strings.EqualFold(local.Workgroup, remote.Workgroup) || !fix.ValidWorkgroup(local.Workgroup) {
		return diag.Issue{}, false
	}
	return diag.Issue{
		ID: "wg:mismatch", Machine: remote.Machine, Source: "remote",
		Title: i18n.Tf("Different workgroup: %s instead of %s", "קבוצת עבודה שונה: %s במקום %s", remote.Workgroup, local.Workgroup),
		Detail: i18n.Tf(
			"Computers in different workgroups are not listed together under Network. This computer will join %s — takes effect after a restart.",
			"מחשבים בקבוצות עבודה שונות לא מופיעים יחד ב\"רשת\". המחשב יצורף ל-%s — השינוי ייכנס לתוקף אחרי אתחול.",
			local.Workgroup),
		Severity: diag.Critical,
		Evidence: "Workgroup = " + remote.Workgroup,
		Fixes:    []string{"workgroup:set"},
		AutoFix:  true,
	}, true
}

// signingText words the signing flag instead of printing true/false, which
// bidi reordering scrambles inside Hebrew sentences.
func signingText(required bool) i18n.Text {
	if required {
		return i18n.T("signing required", "נדרשת חתימה")
	}
	return i18n.T("no signing required", "ללא חובת חתימה")
}

func fixStatus(rs []fix.Result) string {
	if _, bad := tally(rs); bad > 0 {
		return "failed"
	}
	return "done"
}

func fixSummary(rs []fix.Result) i18n.Text {
	ok, _ := tally(rs)
	return i18n.Tf("%d of %d repairs succeeded", "%d תיקונים מתוך %d הצליחו", ok, len(rs))
}

// collectFixIDs unions fix IDs from issues and from probe failures.
func collectFixIDs(issues []diag.Issue, probe smbprobe.Result) []string {
	seen := map[string]bool{}
	var out []string
	for _, is := range issues {
		for _, f := range is.Fixes {
			if !seen[f] {
				seen[f] = true
				out = append(out, f)
			}
		}
	}
	maybe := func(id string) {
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	// Probe-driven universal repairs: unreachable/refused in either direction
	// is most often a disabled firewall rule or stopped service, plus name
	// resolution via hosts.
	if !probe.Reachable && probe.Class != "not-smb" {
		maybe("fw:smb")
		maybe("service:LanmanServer")
		maybe("dns:flush")
	}
	// A signing requirement is not relaxed automatically: every Windows peer
	// signs, so it is never what blocks two NetFix computers.
	return out
}

func tally(rs []fix.Result) (ok int, bad int) {
	for _, r := range rs {
		if r.OK {
			ok++
		} else {
			bad++
		}
	}
	return
}

// hostsEntries builds the name→IP pairs written into the hosts file so name
// resolution works even when NetBIOS/LLMNR browsing is broken.
func (a *Agent) hostsEntries(peerIPs ...string) []fix.PeerEntry {
	var out []fix.PeerEntry
	for _, p := range a.Cfg.SnapshotPeers() {
		if p.IP != "" && p.Name != "" {
			out = append(out, fix.PeerEntry{IP: p.IP, Name: p.Name})
		}
	}
	for _, ip := range peerIPs {
		a.mu.RLock()
		m := a.machines[ip]
		a.mu.RUnlock()
		if m != nil && m.Name != "" && m.Name != a.Cfg.NodeName {
			out = append(out, fix.PeerEntry{IP: ip, Name: m.Name})
		}
	}
	return out
}

// dialPeer returns a thin interface over peer.Client so agent.go and this
// file share the same connection pool.
type peerClient interface {
	call(ctx context.Context, method string, params any, out any) error
	close()
}

type peerAdapter struct {
	c interface {
		Call(ctx context.Context, method string, params any, out any) error
		Close()
	}
}

func (p *peerAdapter) call(ctx context.Context, m string, params any, out any) error {
	return p.c.Call(ctx, m, params, out)
}
func (p *peerAdapter) close() { p.c.Close() }

func (a *Agent) dialPeer(ctx context.Context, ip, port string) (peerClient, error) {
	cl, err := a.callPeer(ctx, ip, port)
	if err != nil {
		return nil, err
	}
	return &peerAdapter{c: cl}, nil
}

// ---- RPC surface re-export for JSON callers ----

// MarshalFixArgs keeps fix.Args JSON round-trippable from the API layer.
func MarshalFixArgs(v any) json.RawMessage {
	b, _ := json.Marshal(v)
	return b
}

// checkVisibility runs the WS-Discovery probe that Windows' Network view
// uses, on both sides. If one side cannot see the other, both re-announce
// once and are probed again.
func (a *Agent) checkVisibility(ctx context.Context, cl peerClient, targetIP string) {
	a.setStep("visible", "running", noText)
	if cl == nil {
		a.setStep("visible", "failed", i18n.T("No NetFix channel", "אין ערוץ תקשור"))
		return
	}
	probe := func() (seesUs, weSee bool) {
		time.Sleep(3 * time.Second) // let fresh announcements settle
		pctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		var theirs []wsd.Computer
		if err := cl.call(pctx, "wsd.probe", nil, &theirs); err == nil {
			seesUs = wsdHas(theirs, a.selfIP())
		}
		mine, _ := wsd.Probe(pctx, a.selfIP(), 3*time.Second)
		weSee = wsdHas(mine, targetIP)
		return
	}
	seesUs, weSee := probe()
	if !seesUs || !weSee {
		a.Lg.Info("pipe", "network view: other side sees this PC=%v, this PC sees it=%v — re-announcing", seesUs, weSee)
		args := fix.Args{}
		if !seesUs {
			a.addFixResults([]fix.Result{fix.Run(ctx, "discovery:republish", args)})
		}
		if !weSee {
			rctx, cancel := context.WithTimeout(ctx, 60*time.Second)
			var rr []fix.Result
			if err := cl.call(rctx, "fix.run", map[string]any{"ids": []string{"discovery:republish"}, "args": args}, &rr); err == nil {
				a.addFixResults(rr)
			}
			cancel()
		}
		seesUs, weSee = probe()
	}
	switch {
	case seesUs && weSee:
		a.setStep("visible", "done", i18n.T("Both computers appear under \"Computer\" in the Network view",
			"שני המחשבים מופיעים תחת \"מחשב\" בתצוגת הרשת"))
	case !seesUs:
		a.setStep("visible", "failed", i18n.T(
			"The other computer does not see this one in its Network view — opening \\\\"+a.Cfg.NodeName+" by name still works",
			"המחשב השני לא רואה את המחשב הזה בתצוגת הרשת — פתיחה לפי שם \\\\"+a.Cfg.NodeName+" עדיין עובדת"))
	default:
		a.setStep("visible", "failed", i18n.T(
			"This computer does not see the other one in its Network view — opening it by name still works",
			"המחשב הזה לא רואה את המחשב השני בתצוגת הרשת — פתיחה לפי שם עדיין עובדת"))
	}
}

func wsdHas(list []wsd.Computer, ip string) bool {
	for _, c := range list {
		if c.IP == ip {
			return true
		}
	}
	return false
}
