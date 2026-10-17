package agent

import (
	"context"
	"errors"
	"fmt"
	"time"

	"netfix/internal/i18n"
	"netfix/internal/shares"
)

// ShareList is what the UI shows when a computer is clicked.
type ShareList struct {
	IP      string         `json:"ip"`
	Machine string         `json:"machine"`
	Source  string         `json:"source"` // local | agent | direct
	Shares  []shares.Share `json:"shares"`
	Error   i18n.Text      `json:"error"`
}

// Shares lists the shared folders of a known computer: this PC directly, a
// NetFix peer through its own agent (works even when SMB browsing is
// broken), anything else straight over SMB.
func (a *Agent) Shares(ctx context.Context, ip string) (ShareList, error) {
	m := a.machineByIP(ip)
	isSelf := ip == a.selfIP()
	if m == nil && !isSelf {
		return ShareList{}, fmt.Errorf("unknown computer %s", ip)
	}
	out := ShareList{IP: ip, Shares: []shares.Share{}}
	if m != nil {
		out.Machine = m.Name
	}
	if isSelf {
		out.Machine = a.Cfg.NodeName
		out.Source = "local"
		s, err := shares.List(ctx, "")
		if err != nil {
			out.Error = i18n.Raw(err.Error())
		} else {
			out.Shares = s
		}
		return out, nil
	}

	if m.HasAgent {
		cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		if cl, err := a.callPeer(cctx, ip, a.portFor(ip)); err == nil {
			var s []shares.Share
			if err := cl.Call(cctx, "shares.list", nil, &s); err == nil {
				out.Source = "agent"
				out.Shares = s
				return out, nil
			}
			a.dropPeer(ip)
		}
	}

	// No agent (or it did not answer): ask the SMB server itself.
	out.Source = "direct"
	dctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	s, err := shares.List(dctx, ip)
	switch {
	case err == nil:
		out.Shares = s
	case errors.Is(err, shares.ErrAccessDenied):
		out.Error = i18n.T(
			"This computer does not list its folders to NetFix. Open it in Explorer to sign in with your user name and password — or install NetFix on it.",
			"המחשב הזה לא מציג את התיקיות שלו ל-NetFix. פתחו אותו בסייר כדי להתחבר עם שם משתמש וסיסמה — או התקינו עליו NetFix.")
	case errors.Is(err, shares.ErrUnreachable):
		out.Error = i18n.T(
			"No file sharing answered at this address (port 445). Run Repair, or check that the computer is on.",
			"שיתוף הקבצים לא עונה בכתובת הזו (פורט 445). הפעילו תיקון, או בדקו שהמחשב דלוק.")
	default:
		out.Error = i18n.Raw(err.Error())
	}
	return out, nil
}

// OpenShare opens \\ip\share (share "" = the computer itself) in the
// signed-in user's Explorer. ip must be a known computer and share a plain
// share name — never a free-form path.
func (a *Agent) OpenShare(ip, share string) (string, error) {
	if a.machineByIP(ip) == nil && ip != a.selfIP() {
		return "", fmt.Errorf("unknown computer %s", ip)
	}
	unc, err := shares.UNC(ip, share)
	if err != nil {
		return "", err
	}
	if err := shares.OpenInExplorer(unc); err != nil {
		return "", err
	}
	a.Lg.Info("shares", "opened %s in Explorer", unc)
	return unc, nil
}
