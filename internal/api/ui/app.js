/* NetFix UI — state fetch, SSE stream, canvas topology, EN/HE. No dependencies. */
"use strict";

const $ = (id) => document.getElementById(id);

/* ───── i18n ───── */
const STR = {
  en: {
    tagline: "Workgroup file-sharing repair",
    live: "Live", reconnecting: "Reconnecting…",
    rediagnose: "Re-diagnose", scan: "Scan network", addComputer: "Add computer",
    health: "Network health",
    kpiComputers: "Computers", kpiOnline: "Online", kpiCritical: "Blocking", kpiWarnings: "Warnings",
    repairAll: "Repair all computers", repairing: "Repairing…", repairDone: "Path verified ✓",
    ctaSub: "diagnose · repair · verify",
    pipelineTo: "Connect pipeline →",
    networkMap: "Network map",
    stOk: "Healthy", stWarn: "Warning", stCrit: "Blocked", stOff: "Offline",
    issues: "Active issues", all: "All",
    sevCritical: "Critical", sevWarn: "Warning", sevInfo: "Info",
    computers: "Computers on the network", liveLog: "Live log",
    footNote: "Agent channel: TCP 47654 · discovery: UDP 47655 · UI: 127.0.0.1 only",
    addTitle: "Add a computer to the workgroup",
    peerIp: "IP address of the other computer", peerName: "Computer name (optional)",
    peerHint: "Computers with NetFix installed join automatically. Use this only for machines on another subnet.",
    cancel: "Cancel", add: "Add",
    headNoPeers: "Only this computer so far",
    subNoPeers: "Install NetFix on the other computers — they find each other and join automatically.",
    headAllGood: (n) => `<em class="ok">All ${n} computers</em> can share files`,
    subAllGood: "Firewall, network profile, SMB and name resolution check out on every machine.",
    headCrit: (c, m) => `<em>${c} blocking ${c === 1 ? "issue" : "issues"}</em> on ${m} ${m === 1 ? "computer" : "computers"}`,
    subCrit: "Press Repair — NetFix fixes both sides over its own channel, even when SMB itself is broken.",
    headWarn: (w) => `Sharing works, with <em>${w} ${w === 1 ? "warning" : "warnings"}</em>`,
    subWarn: "Nothing is blocking right now, but these settings often break after the next Windows update.",
    waiting: "Waiting for the NetFix agent…",
    running: "Running…", verified: "Verified", finished: "Finished", notVerified: "Not verified",
    noIssues: "No issues — the network is talking", loading: "Running diagnostics…",
    noIssuesFilter: "Nothing at this severity",
    nComputers: (n) => `${n} ${n === 1 ? "computer" : "computers"}`,
    mapMeta: (n, on) => `${n} computers · ${on} online`,
    thisComputer: "This PC",
    fAgent: "NetFix", fSmb: "SMB", fLatency: "Latency", fWorkgroup: "Workgroup",
    noAgent: "not installed", blocked: "blocked",
    repair: "Repair", offline: "Offline", healthy: "Healthy",
    nIssues: (n) => `${n} ${n === 1 ? "issue" : "issues"}`,
    evidence: "Evidence",
    toastDiag: "Diagnostics started", toastScan: "Network scan started",
    toastAdded: "Computer added", toastRepair: "Repair started",
    fVersion: "Version",
    updDownloading: (v, from, p) => `Downloading update ${v} from ${from} · ${p}%`,
    updInstalling: (v) => `Installing update ${v}…`,
    updRestarting: (v) => `Restarting into ${v}…`,
    updFailed: (v, e) => `Update ${v} failed: ${e}`,
    behind: (v) => `Updating to ${v}`,
    close: "Close", folders: "Folders", open: "Open",
    showAdmin: "Show admin shares (C$, ADMIN$)",
    openComputer: "Open in Explorer",
    srcLocal: "This computer", srcAgent: "Listed by its NetFix agent", srcDirect: "Asked over SMB",
    nShares: (n) => `${n} shared ${n === 1 ? "folder" : "folders"}`,
    noShares: "No shared folders on this computer.",
    noSharesHint: "Share a folder: right-click it → Properties → Sharing → Advanced Sharing.",
    printer: "Printer", adminShare: "Admin share",
    opened: (u) => `Opened ${u} in Explorer`,
    openFailed: (e) => `Could not open: ${e}`,
    clickHint: "Click a computer to see its shared folders",
    sharingAccount: "Sharing account",
    acctLead: "One network login, identical on every NetFix computer — so folders open without anyone typing a user name or password.",
    acctP1: "Creates a regular (non-admin) local user “NetFixShare” on every NetFix computer, hidden from the sign-in screen.",
    acctP2: "A long random password — nobody needs to know or type it; each computer remembers it for you.",
    acctP3: "It can open the shared folders, nothing else on the disk. Works whatever account you sign in to Windows with (Microsoft account, PIN).",
    acctP4: "First, the NetFix channel between the computers is encrypted, so the password never travels in clear text.",
    acctCreate: "Create sharing account", acctCreating: "Setting up all computers…",
    acctUser: "User", acctPassword: "Password",
    acctShow: "Show password", acctHide: "Hide", acctCopy: "Copy",
    acctCopied: "Password copied",
    acctManual: "For a phone, TV or NAS without NetFix: when asked, enter user NetFixShare and this password.",
    acctRemove: "Remove from all computers", acctRemoveQ: "Remove the NetFixShare user from every computer? Folders will ask for a password again.",
    acctOK: "Ready", acctWait: "Pending", acctNA: "No NetFix",
    acctChannel: (on) => on ? "NetFix channel: encrypted" : "NetFix channel: not encrypted yet",
    fShare: "Sharing",
    fixAccess: "Fix access", fixAccessAll: "Fix access (all computers)",
    fixing: (step) => `Fixing access… ${step}`,
    fixAuto: "This computer looked blocked — fixing access automatically.",
    fixOK: "Access fixed — folders reloaded.",
    fixBad: (why) => `Not fully fixed: ${why}`,
    fixBusy: "Another repair is running — wait for it to finish.",
  },
  he: {
    tagline: "שיקום שיתוף קבצים ב-Workgroup",
    live: "מחובר", reconnecting: "מתחבר מחדש…",
    rediagnose: "אבחון מחדש", scan: "סריקת רשת", addComputer: "צירוף מחשב",
    health: "בריאות הרשת",
    kpiComputers: "מחשבים", kpiOnline: "מקוונים", kpiCritical: "חוסמות", kpiWarnings: "אזהרות",
    repairAll: "תקן את כל המחשבים", repairing: "מתקן…", repairDone: "הנתיב אומת ✓",
    ctaSub: "אבחון · תיקון · אימות",
    pipelineTo: "ציר חיבור ←",
    networkMap: "מפת הרשת",
    stOk: "תקין", stWarn: "אזהרה", stCrit: "חסום", stOff: "לא מקוון",
    issues: "בעיות פעילות", all: "הכול",
    sevCritical: "קריטי", sevWarn: "אזהרה", sevInfo: "מידע",
    computers: "מחשבים ברשת", liveLog: "יומן חי",
    footNote: "ערוץ סוכנים: TCP 47654 · גילוי: UDP 47655 · ממשק: 127.0.0.1 בלבד",
    addTitle: "צירוף מחשב ל-Workgroup",
    peerIp: "כתובת IP של המחשב השני", peerName: "שם מחשב (לא חובה)",
    peerHint: "מחשבים שמותקן עליהם NetFix מצטרפים אוטומטית. השתמשו בזה רק למחשבים בתת-רשת אחרת.",
    cancel: "ביטול", add: "צירוף",
    headNoPeers: "בינתיים רק המחשב הזה",
    subNoPeers: "התקינו את NetFix על שאר המחשבים — הם ימצאו זה את זה ויצטרפו אוטומטית.",
    headAllGood: (n) => `<em class="ok">כל ${n} המחשבים</em> משתפים קבצים`,
    subAllGood: "חומת אש, פרופיל רשת, SMB ופתרון שמות — הכול תקין בכל המחשבים.",
    headCrit: (c, m) => `<em>${c} ${c === 1 ? "בעיה חוסמת" : "בעיות חוסמות"}</em> ב-${m} ${m === 1 ? "מחשב" : "מחשבים"}`,
    subCrit: "לחצו תיקון — NetFix מתקן את שני הצדדים דרך ערוץ משלו, גם כש-SMB עצמו שבור.",
    headWarn: (w) => `השיתוף עובד, עם <em>${w} ${w === 1 ? "אזהרה" : "אזהרות"}</em>`,
    subWarn: "שום דבר לא חוסם כרגע, אבל ההגדרות האלה נוטות להישבר בעדכון Windows הבא.",
    waiting: "ממתין לסוכן NetFix…",
    running: "פועל…", verified: "אומת", finished: "הסתיים", notVerified: "לא אומת",
    noIssues: "אין בעיות — הרשת מתקשרת", loading: "מריץ אבחון…",
    noIssuesFilter: "אין בעיות ברמה הזו",
    nComputers: (n) => `${n} מחשבים`,
    mapMeta: (n, on) => `${n} מחשבים · ${on} מקוונים`,
    thisComputer: "המחשב הזה",
    fAgent: "NetFix", fSmb: "SMB", fLatency: "זמן תגובה", fWorkgroup: "קבוצת עבודה",
    noAgent: "לא מותקן", blocked: "חסום",
    repair: "תיקון", offline: "לא מקוון", healthy: "תקין",
    nIssues: (n) => `${n} ${n === 1 ? "בעיה" : "בעיות"}`,
    evidence: "ראיה",
    toastDiag: "האבחון התחיל", toastScan: "סריקת הרשת התחילה",
    toastAdded: "המחשב צורף", toastRepair: "התיקון התחיל",
    fVersion: "גרסה",
    updDownloading: (v, from, p) => `מוריד עדכון ${v} מ-${from} · ${p}%`,
    updInstalling: (v) => `מתקין עדכון ${v}…`,
    updRestarting: (v) => `מפעיל מחדש בגרסה ${v}…`,
    updFailed: (v, e) => `עדכון ${v} נכשל: ${e}`,
    behind: (v) => `מתעדכן ל-${v}`,
    close: "סגירה", folders: "תיקיות", open: "פתיחה",
    showAdmin: "הצג שיתופי ניהול (C$, ADMIN$)",
    openComputer: "פתיחה בסייר",
    srcLocal: "המחשב הזה", srcAgent: "התקבל מסוכן NetFix שלו", srcDirect: "נשאל ישירות ב-SMB",
    nShares: (n) => `${n} ${n === 1 ? "תיקייה משותפת" : "תיקיות משותפות"}`,
    noShares: "אין תיקיות משותפות במחשב הזה.",
    noSharesHint: "לשיתוף תיקייה: קליק ימני ← מאפיינים ← שיתוף ← שיתוף מתקדם.",
    printer: "מדפסת", adminShare: "שיתוף ניהול",
    opened: (u) => `${u} נפתח בסייר`,
    openFailed: (e) => `לא ניתן לפתוח: ${e}`,
    clickHint: "לחצו על מחשב כדי לראות את התיקיות המשותפות שלו",
    sharingAccount: "חשבון שיתוף",
    acctLead: "התחברות רשת אחת, זהה בכל מחשבי NetFix — כך התיקיות נפתחות בלי שאף אחד מקליד שם משתמש או סיסמה.",
    acctP1: "יוצר משתמש מקומי רגיל (לא מנהל) בשם „NetFixShare” בכל מחשב עם NetFix, מוסתר ממסך הכניסה.",
    acctP2: "סיסמה ארוכה ורנדומלית — אף אחד לא צריך לדעת או להקליד אותה; כל מחשב זוכר אותה בשבילכם.",
    acctP3: "הוא יכול לפתוח את התיקיות המשותפות ותו לא. עובד עם כל סוג כניסה ל-Windows (חשבון מיקרוסופט, PIN).",
    acctP4: "קודם מוצפן ערוץ NetFix בין המחשבים, כך שהסיסמה אף פעם לא עוברת גלויה ברשת.",
    acctCreate: "צור חשבון שיתוף", acctCreating: "מגדיר את כל המחשבים…",
    acctUser: "משתמש", acctPassword: "סיסמה",
    acctShow: "הצג סיסמה", acctHide: "הסתר", acctCopy: "העתק",
    acctCopied: "הסיסמה הועתקה",
    acctManual: "לטלפון, טלוויזיה או NAS בלי NetFix: כשמתבקשים, הזינו משתמש NetFixShare ואת הסיסמה הזו.",
    acctRemove: "הסר מכל המחשבים", acctRemoveQ: "להסיר את המשתמש NetFixShare מכל המחשבים? התיקיות יבקשו שוב סיסמה.",
    acctOK: "מוכן", acctWait: "ממתין", acctNA: "ללא NetFix",
    acctChannel: (on) => on ? "ערוץ NetFix: מוצפן" : "ערוץ NetFix: עדיין לא מוצפן",
    fShare: "שיתוף",
    fixAccess: "תקן גישה", fixAccessAll: "תקן גישה (כל המחשבים)",
    fixing: (step) => `מתקן גישה… ${step}`,
    fixAuto: "המחשב נראה חסום — מתקן גישה אוטומטית.",
    fixOK: "הגישה תוקנה — התיקיות נטענו מחדש.",
    fixBad: (why) => `לא תוקן עד הסוף: ${why}`,
    fixBusy: "תיקון אחר כבר פועל — המתינו לסיומו.",
  },
};

let lang = "en";
// English is the default; the key is versioned so older stored "he" choices reset once.
try { const s = localStorage.getItem("netfix.lang.v2"); if (s === "he" || s === "en") lang = s; } catch (_) {}

function t(key, ...args) {
  const v = STR[lang][key] ?? STR.en[key] ?? key;
  return typeof v === "function" ? v(...args) : v;
}
/* Bilingual text from the agent: {en,he} objects, or plain strings from older agents. */
function tx(v) {
  if (v && typeof v === "object") return v[lang] || v.en || "";
  return v || "";
}

function applyLang() {
  const html = document.documentElement;
  html.lang = lang;
  html.dir = lang === "he" ? "rtl" : "ltr";
  document.querySelectorAll("[data-i18n]").forEach((el) => { el.textContent = t(el.dataset.i18n); });
  document.querySelectorAll("[data-i18n-title]").forEach((el) => { el.title = t(el.dataset.i18nTitle); });
  document.querySelectorAll(".lang button").forEach((b) => b.classList.toggle("on", b.dataset.lang === lang));
  if (lastState) render(lastState);
  if (lastPipeline) renderPipeline(lastPipeline);
  if (drawerData) renderDrawer();
  if ($("acctModal").open) renderAccount();
  $("topoMeta").title = t("clickHint");
}

/* ───── state ───── */
let lastState = null, lastPipeline = null, fixNames = {};
let issueFilter = "all", logFilter = "all", connecting = false, sseUp = false;

let acct = null, acctBusy = false, acctPw = null;
async function fetchAccount() {
  try { acct = await (await fetch("/api/account")).json(); } catch (_) {}
  $("acctDot").classList.toggle("on", !!(acct && acct.configured));
  if ($("acctModal").open) renderAccount();
}

async function fetchState() {
  try {
    const r = await fetch("/api/state");
    if (!r.ok) throw new Error(r.status);
    lastState = await r.json();
    fetchAccount();
    render(lastState);
  } catch (_) {
    $("headline").textContent = t("waiting");
  }
}

async function loadFixNames() {
  try { fixNames = await (await fetch("/api/fixes")).json(); } catch (_) {}
}
const fixName = (id) => tx(fixNames[id]) || id;

function machineState(m) {
  if (!m.isSelf && !m.online) return "off";
  const iss = m.issues || [];
  if (iss.some((i) => i.severity === "critical")) return "crit";
  if (m.smb && !m.smb.reachable && !m.isSelf) return "crit";
  if (iss.some((i) => i.severity === "warn")) return "warn";
  return "ok";
}

function render(st) {
  const machines = st.machines || [];
  const issues = st.issues || [];
  const others = machines.filter((m) => !m.isSelf);
  const crit = issues.filter((i) => i.severity === "critical");
  const warn = issues.filter((i) => i.severity === "warn");

  // gauge: healthy 1, warning .7, blocked .25, offline 0
  const W = { ok: 1, warn: 0.7, crit: 0.25, off: 0 };
  const all = machines.length ? machines : [st.self];
  const score = Math.round((100 * all.reduce((s, m) => s + W[machineState(m)], 0)) / all.length);
  const fill = $("gaugeFill");
  fill.style.strokeDashoffset = String(314.16 * (1 - score / 100));
  fill.style.stroke = score >= 85 ? "var(--ok)" : score >= 55 ? "var(--warn)" : "var(--crit)";
  $("gaugeNum").innerHTML = `${score}<small>%</small>`;

  const wg = st.self && st.self.snapshot && st.self.snapshot.workgroup;
  $("eyebrow").textContent = `WORKGROUP · ${wg || "—"} · ${st.self.name || ""} ${st.self.ip || ""}`;

  const h = $("headline"), sub = $("subline");
  if (!st.self || !st.self.snapshot) { h.textContent = t("loading"); sub.textContent = ""; }
  else if (!others.length) { h.textContent = t("headNoPeers"); sub.textContent = t("subNoPeers"); }
  else if (crit.length) {
    const hit = new Set(crit.map((i) => i.machine)).size || 1;
    h.innerHTML = t("headCrit", crit.length, hit); sub.textContent = t("subCrit");
  } else if (warn.length) { h.innerHTML = t("headWarn", warn.length); sub.textContent = t("subWarn"); }
  else { h.innerHTML = t("headAllGood", machines.length); sub.textContent = t("subAllGood"); }

  $("kpiMachines").textContent = machines.length || 1;
  $("kpiOnline").textContent = machines.filter((m) => m.online || m.isSelf).length || 1;
  setKpi("kpiCrit", crit.length);
  setKpi("kpiWarn", warn.length);

  $("ver").textContent = st.version ? "v" + st.version : "";
  renderUpdate(st.update);
  renderIssues(issues);
  renderMachines(machines);
  if (st.pipeline && st.pipeline.started) renderPipeline(st.pipeline);
}
function setKpi(id, n) { const el = $(id); el.textContent = n; el.classList.toggle("zero", n === 0); }

/* ───── update banner ───── */
function renderUpdate(u) {
  const el = $("upd");
  const fresh = u && u.at && Date.now() - u.at < 10 * 60 * 1000; // hide stale failures
  if (!u || !fresh || !["downloading", "installing", "restarting", "failed"].includes(u.state)) { el.hidden = true; return; }
  el.hidden = false;
  el.classList.toggle("failed", u.state === "failed");
  const txt = u.state === "downloading" ? t("updDownloading", u.version, u.from, u.progress || 0)
    : u.state === "installing" ? t("updInstalling", u.version)
    : u.state === "restarting" ? t("updRestarting", u.version)
    : t("updFailed", u.version || "?", u.error || "");
  $("updText").textContent = txt;
  el.title = txt;
}
const newestVersion = (ms) => ms.map((m) => m.version).filter(Boolean)
  .sort((a, b) => cmpVer(b, a))[0] || "";
function cmpVer(a, b) {
  const [am, an] = String(a).split(".").map(Number), [bm, bn] = String(b).split(".").map(Number);
  return (am - bm) || (an - bn) || 0;
}

/* ───── issues ───── */
const ICON = {
  critical: '<svg viewBox="0 0 24 24"><path d="M12 3 2.5 20h19z"/><path d="M12 10v4.5M12 17.5v.01"/></svg>',
  warn: '<svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M12 7.5v5.5M12 16.5v.01"/></svg>',
  info: '<svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M12 11v5.5M12 7.5v.01"/></svg>',
  ok: '<svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="m8 12.5 2.7 2.7L16.5 9.5"/></svg>',
  bad: '<svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="m9 9 6 6M15 9l-6 6"/></svg>',
  pc: '<svg viewBox="0 0 24 24"><rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8 20h8M12 16v4"/></svg>',
  folder: '<svg viewBox="0 0 24 24"><path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/></svg>',
  printer: '<svg viewBox="0 0 24 24"><path d="M7 9V4h10v5M7 17H5a2 2 0 0 1-2-2v-4a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2v4a2 2 0 0 1-2 2h-2"/><rect x="7" y="14" width="10" height="6" rx="1"/></svg>',
  lock: '<svg viewBox="0 0 24 24"><rect x="5" y="11" width="14" height="9" rx="2"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/></svg>',
  ext: '<svg viewBox="0 0 24 24"><path d="M14 4h6v6M20 4l-9 9M18 14v5a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1h5"/></svg>',
};
const SEV_RANK = { critical: 0, warn: 1, info: 2 };

function renderIssues(issues) {
  const el = $("issues");
  if (!lastState || !lastState.self || (!lastState.self.snapshot && !issues.length)) {
    setHTML(el, `<div class="empty">${ICON.info}<span>${esc(t("loading"))}</span></div>`);
    return;
  }
  const list = issues
    .filter((i) => issueFilter === "all" || i.severity === issueFilter)
    .sort((a, b) => (SEV_RANK[a.severity] ?? 3) - (SEV_RANK[b.severity] ?? 3));
  if (!issues.length) {
    setHTML(el, `<div class="empty ok">${ICON.ok}<span>${esc(t("noIssues"))}</span></div>`);
    return;
  }
  if (!list.length) {
    setHTML(el, `<div class="empty">${ICON.ok}<span>${esc(t("noIssuesFilter"))}</span></div>`);
    return;
  }
  setHTML(el, list.map((iss, n) => `
    <article class="issue ${esc(iss.severity)}" style="animation-delay:${Math.min(n, 8) * 30}ms">
      <span class="sev-ico">${ICON[iss.severity] || ICON.info}</span>
      <div class="issue-top">
        <span class="issue-title">${esc(tx(iss.title))}</span>
        <span class="issue-machine mono">${esc(iss.machine)}</span>
      </div>
      <div class="issue-detail">${esc(tx(iss.detail))}</div>
      ${iss.evidence ? `<details><summary>${esc(t("evidence"))}</summary><code>${esc(iss.evidence)}</code></details>` : ""}
      ${(iss.fixes || []).length ? `<div class="fixes">${iss.fixes.map((f) => `<span class="fix-chip">${esc(fixName(f))}</span>`).join("")}</div>` : ""}
    </article>`).join(""));
}

/* ───── machines ───── */
function renderMachines(machines) {
  $("machinesMeta").textContent = t("nComputers", machines.length);
  const newest = newestVersion(machines);
  const sorted = [...machines].sort((a, b) => (b.isSelf - a.isSelf) || String(a.name).localeCompare(String(b.name)));
  setHTML($("machines"), sorted.map((m) => {
    const st = machineState(m);
    const smb = m.smb;
    const iss = m.issues || [];
    const smbTxt = smb ? (smb.reachable ? `${smb.dialect || "ok"}${smb.signingRequired ? " · sign" : ""}` : `${t("blocked")} (${smb.class})`) : "—";
    const lat = smb && smb.reachable ? `${smb.latencyMs || 0} ms` : "—";
    const agent = m.hasAgent ? (m.agentAddr ? "✓ :" + m.agentAddr.split(":").pop() : "✓") : t("noAgent");
    const wg = (m.snapshot && m.snapshot.workgroup) || "—";
    const stateTxt = st === "off" ? t("offline") : iss.length ? t("nIssues", iss.length) : t("healthy");
    const canRepair = !m.isSelf && m.hasAgent && !connecting;
    return `
    <article class="mcard ${st}">
      <div class="mc-top">
        <span class="mc-ico">${ICON.pc}</span>
        <div style="min-width:0">
          <div class="mc-name">${esc(m.name || m.ip)}</div>
          <div class="mc-ip mono ltr">${esc(m.ip)}${m.version ? `<span class="mc-ver ${cmpVer(m.version, newest) < 0 ? "behind" : ""}" title="${cmpVer(m.version, newest) < 0 ? esc(t("behind", newest)) : ""}">v${esc(m.version)}</span>` : ""}</div>
        </div>
        ${m.isSelf ? `<span class="mc-self">${esc(t("thisComputer"))}</span>` : ""}
      </div>
      <dl class="mc-facts">
        <div class="fact"><dt>${esc(t("fAgent"))}</dt><dd>${esc(agent)}</dd></div>
        <div class="fact"><dt>${esc(t("fSmb"))}</dt><dd>${esc(smbTxt)}</dd></div>
        <div class="fact"><dt>${esc(t("fLatency"))}</dt><dd>${esc(lat)}</dd></div>
        <div class="fact"><dt>${esc(t("fWorkgroup"))}</dt><dd>${esc(wg)}</dd></div>
        ${acct && acct.configured ? `<div class="fact"><dt>${esc(t("fShare"))}</dt><dd>${(() => {
          const row = (acct.machines || []).find((x) => x.ip === m.ip);
          return row && row.ok ? "✓ NetFixShare" : row && row.hasAgent ? "…" : "—";
        })()}</dd></div>` : ""}
      </dl>
      <div class="mc-foot">
        <span class="mc-state"><i class="dot ${st}"></i>${esc(stateTxt)}</span>
        <span style="display:flex;gap:6px">
          <button class="btn small" data-shares="${esc(m.ip)}">${esc(t("folders"))}</button>
          ${m.isSelf ? "" : `<button class="btn small" data-repair="${esc(m.ip)}" ${canRepair ? "" : "disabled"}>${esc(t("repair"))}</button>`}
        </span>
      </div>
    </article>`;
  }).join(""));
}

/* ───── pipeline ───── */
function renderPipeline(p) {
  lastPipeline = p;
  trackFix(p);
  const sec = $("pipeline");
  if (!p || !p.started) { sec.hidden = true; return; }
  sec.hidden = false;
  $("pipeTarget").textContent = p.target || "—";
  const pill = $("pipeState");
  pill.textContent = p.running ? t("running") : p.verified ? t("verified") : t("notVerified");
  pill.className = "pill " + (p.running ? "running" : p.verified ? "ok" : "bad");

  const steps = p.steps || [];
  $("stepper").innerHTML = steps.map((s, i) => `
    <li class="${esc(s.status)}" title="${esc(tx(s.detail))}">
      <span class="node">${s.status === "done" ? "✓" : s.status === "failed" ? "✕" : i + 1}</span>
      <span class="lbl">${esc(tx(s.title))}</span>
    </li>`).join("");
  $("stepDetail").innerHTML = steps
    .filter((s) => tx(s.detail))
    .map((s) => `<div><b>${esc(tx(s.title))}</b><span title="${esc(tx(s.detail))}">${esc(tx(s.detail))}</span></div>`)
    .join("");

  $("fixStrip").innerHTML = (p.fixes || []).map((f) =>
    `<span class="fix-chip ${f.ok ? "ok" : "bad"}" title="${esc(tx(f.message))}">${f.ok ? "✓" : "✕"} ${esc(fixName(f.fixId))}</span>`).join("");

  const sum = $("pipeSummary");
  if (!p.running && tx(p.summary)) {
    sum.hidden = false;
    sum.className = "verdict " + (p.verified ? "ok" : "bad");
    sum.innerHTML = (p.verified ? ICON.ok : ICON.bad) + `<span>${esc(tx(p.summary))}</span>`;
  } else sum.hidden = true;

  setConnecting(!!p.running, p.verified);
}

function setConnecting(on, verified) {
  const b = $("btnConnect");
  if (on === connecting) return;
  connecting = on;
  b.disabled = on;
  b.classList.toggle("busy", on);
  $("ctaLabel").textContent = on ? t("repairing") : verified ? t("repairDone") : t("repairAll");
  if (!on) setTimeout(() => { if (!connecting) $("ctaLabel").textContent = t("repairAll"); }, 4000);
  if (lastState) renderMachines(lastState.machines || []);
}

/* ───── log ───── */
function appendLog(e) {
  if (logFilter !== "all" && e.level !== logFilter) return;
  const el = $("log");
  const d = new Date(e.time);
  const hh = [d.getHours(), d.getMinutes(), d.getSeconds()].map((n) => String(n).padStart(2, "0")).join(":");
  const line = document.createElement("div");
  line.className = "log-line";
  line.innerHTML = `<span class="t">${hh}</span><span class="lvl ${esc(e.level)}">${esc(e.level)}</span><span class="src">${esc(e.source)}</span><span class="msg" title="${esc(e.message)}">${esc(e.message)}</span>`;
  const stick = el.scrollTop + el.clientHeight >= el.scrollHeight - 30;
  el.appendChild(line);
  while (el.children.length > 400) el.removeChild(el.firstChild);
  if (stick) el.scrollTop = el.scrollHeight;
}
async function loadLogs() {
  try { for (const e of await (await fetch("/api/log")).json()) appendLog(e); } catch (_) {}
}

/* ───── topology ───── */
const COL = { ok: "#5be3a0", warn: "#ffb547", crit: "#ff5f5a", off: "#47524f", accent: "#38d6ff" };
let hitNodes = [];
const reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;

function renderTopology() {
  const cv = $("topo");
  const st = lastState;
  const dpr = window.devicePixelRatio || 1;
  const W = cv.clientWidth || 800, H = cv.clientHeight || 420;
  if (cv.width !== Math.round(W * dpr) || cv.height !== Math.round(H * dpr)) {
    cv.width = Math.round(W * dpr); cv.height = Math.round(H * dpr);
  }
  const ctx = cv.getContext("2d");
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.clearRect(0, 0, W, H);
  if (!st) return;

  const now = reduceMotion ? 0 : performance.now();
  const cx = W / 2, cy = H / 2 - 8;

  // concentric range rings
  ctx.lineWidth = 1;
  for (let r = 70; r < Math.max(W, H); r += 70) {
    ctx.beginPath(); ctx.arc(cx, cy, r, 0, Math.PI * 2);
    ctx.strokeStyle = `rgba(56,214,255,${Math.max(0.012, 0.06 - r / 9000)})`; ctx.stroke();
  }
  // radar sweep
  if (!reduceMotion) {
    const a = (now / 4200) % (Math.PI * 2) * 1;
    const g = ctx.createConicGradient ? ctx.createConicGradient(a, cx, cy) : null;
    if (g) {
      g.addColorStop(0, "rgba(56,214,255,.10)"); g.addColorStop(0.08, "rgba(56,214,255,0)"); g.addColorStop(1, "rgba(56,214,255,0)");
      ctx.fillStyle = g; ctx.beginPath(); ctx.arc(cx, cy, Math.max(W, H), 0, Math.PI * 2); ctx.fill();
    }
  }

  const machines = st.machines || [];
  const self = machines.find((m) => m.isSelf) || { ...st.self, isSelf: true, online: true };
  const others = machines.filter((m) => !m.isSelf);
  const rx = Math.min(W * 0.38, 340), ry = Math.min(H * 0.34, 150);
  const nodes = others.map((m, i) => {
    const ang = others.length === 1 ? -Math.PI / 2 : -Math.PI / 2 + (i * 2 * Math.PI) / others.length;
    return { m, x: cx + rx * Math.cos(ang), y: cy + ry * Math.sin(ang) };
  });

  // links (gently curved) + travelling packets
  for (const n of nodes) {
    const s = machineState(n.m);
    const mx = (cx + n.x) / 2 + (n.y - cy) * 0.12, my = (cy + n.y) / 2 - (n.x - cx) * 0.12;
    ctx.beginPath(); ctx.moveTo(cx, cy); ctx.quadraticCurveTo(mx, my, n.x, n.y);
    ctx.setLineDash(s === "off" ? [4, 6] : s === "crit" ? [10, 6] : []);
    ctx.lineWidth = s === "ok" ? 2 : 1.5;
    ctx.strokeStyle = s === "off" ? "rgba(71,82,79,.6)" : hexA(COL[s], s === "ok" ? 0.55 : 0.5);
    ctx.stroke(); ctx.setLineDash([]);
    if ((s === "ok" || s === "warn") && !reduceMotion) {
      for (const off of [0, 0.5]) {
        const tt = ((now / 1700) + off + n.x / 997) % 1;
        const px = (1 - tt) ** 2 * cx + 2 * (1 - tt) * tt * mx + tt ** 2 * n.x;
        const py = (1 - tt) ** 2 * cy + 2 * (1 - tt) * tt * my + tt ** 2 * n.y;
        ctx.save(); ctx.shadowColor = COL[s]; ctx.shadowBlur = 10;
        ctx.beginPath(); ctx.arc(px, py, 2.6, 0, Math.PI * 2); ctx.fillStyle = COL[s]; ctx.fill(); ctx.restore();
      }
    }
  }

  drawNode(ctx, cx, cy, 40, self, machineState(self), true, now);
  for (const n of nodes) drawNode(ctx, n.x, n.y, 30, n.m, machineState(n.m), false, now);
  hitNodes = [{ x: cx, y: cy, r: 46, ip: self.ip }, ...nodes.map((n) => ({ x: n.x, y: n.y, r: 36, ip: n.m.ip }))];

  $("topoMeta").textContent = t("mapMeta", machines.length || 1, machines.filter((m) => m.online || m.isSelf).length || 1);
}

function drawNode(ctx, x, y, r, m, s, isSelf, now) {
  const col = COL[s];
  // pulse halo
  if (s !== "off" && !reduceMotion) {
    const k = (now / 1600 + x / 503) % 1;
    ctx.beginPath(); ctx.arc(x, y, r + 4 + k * 18, 0, Math.PI * 2);
    ctx.strokeStyle = hexA(col, (1 - k) * 0.35); ctx.lineWidth = 1.2; ctx.stroke();
  }
  // body
  const grd = ctx.createRadialGradient(x, y - r * 0.4, r * 0.2, x, y, r);
  grd.addColorStop(0, "#232a2e"); grd.addColorStop(1, "#131719");
  ctx.save();
  ctx.shadowColor = hexA(col, 0.45); ctx.shadowBlur = isSelf ? 26 : 16;
  ctx.beginPath(); ctx.arc(x, y, r, 0, Math.PI * 2); ctx.fillStyle = grd; ctx.fill();
  ctx.restore();
  ctx.beginPath(); ctx.arc(x, y, r, 0, Math.PI * 2);
  ctx.lineWidth = isSelf ? 2.6 : 2; ctx.strokeStyle = col; ctx.stroke();
  if (isSelf) { ctx.beginPath(); ctx.arc(x, y, r + 6, 0, Math.PI * 2); ctx.strokeStyle = hexA(COL.accent, 0.35); ctx.lineWidth = 1; ctx.stroke(); }
  // monitor glyph
  const w = r * 0.86, h = r * 0.56;
  ctx.strokeStyle = m.hasAgent || isSelf ? col : "#64706d"; ctx.lineWidth = 1.8; ctx.lineJoin = "round";
  roundRect(ctx, x - w / 2, y - h / 2 - 3, w, h, 3); ctx.stroke();
  ctx.beginPath(); ctx.moveTo(x - w * 0.22, y + h / 2 + 4); ctx.lineTo(x + w * 0.22, y + h / 2 + 4); ctx.stroke();
  // labels
  ctx.textAlign = "center"; ctx.direction = "ltr";
  ctx.font = `700 ${isSelf ? 14 : 13}px Bahnschrift, 'Segoe UI', sans-serif`;
  ctx.fillStyle = "#e7ecea"; ctx.fillText(m.name || m.ip || "PC", x, y + r + 20);
  ctx.font = "11px 'Cascadia Mono', Consolas, monospace";
  ctx.fillStyle = "#64706d"; ctx.fillText(m.ip || "", x, y + r + 35);
}

function roundRect(ctx, x, y, w, h, r) {
  ctx.beginPath(); ctx.moveTo(x + r, y); ctx.arcTo(x + w, y, x + w, y + h, r); ctx.arcTo(x + w, y + h, x, y + h, r);
  ctx.arcTo(x, y + h, x, y, r); ctx.arcTo(x, y, x + w, y, r); ctx.closePath();
}
function hexA(hex, a) {
  const n = parseInt(hex.slice(1), 16);
  return `rgba(${n >> 16},${(n >> 8) & 255},${n & 255},${a})`;
}
function setHTML(el, html) {
  if (el._html === html) return;
  el._html = html;
  el.innerHTML = html;
}
function esc(s) {
  return String(s ?? "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}

/* ───── shared folders drawer ───── */
let drawerIP = null, drawerData = null;

let fixIP = null, fixStart = 0, fixAutoTried = {};

function openShares(ip) {
  if (!ip) return;
  const switching = drawerIP !== ip;
  drawerIP = ip; drawerData = null;
  if (switching && fixIP !== ip) { $("drFixSt").hidden = true; }
  const self = lastState && lastState.self && lastState.self.ip === ip;
  $("drFix").querySelector("span").textContent = t(self ? "fixAccessAll" : "fixAccess");
  const m = (lastState && (lastState.machines || []).find((x) => x.ip === ip)) || {};
  $("drTitle").textContent = m.name || ip;
  $("drSub").textContent = "\\\\" + ip;
  $("drMeta").innerHTML = "";
  $("drBody").innerHTML = '<div class="skeleton"></div><div class="skeleton"></div><div class="skeleton"></div>';
  $("scrim").hidden = false; $("drawer").hidden = false;
  $("drClose").focus();
  fetch("/api/shares?ip=" + encodeURIComponent(ip))
    .then((r) => (r.ok ? r.json() : r.text().then((x) => { throw new Error(x); })))
    .then((d) => { if (drawerIP === ip) { drawerData = d; renderDrawer(); maybeAutoFix(ip, d); } })
    .catch((e) => { if (drawerIP === ip) $("drBody").innerHTML = `<div class="dr-error">${esc(e.message)}</div>`; });
}

function renderDrawer() {
  const d = drawerData;
  if (!d) return;
  if (d.machine) $("drTitle").textContent = d.machine;
  const showAdmin = $("drAdmin").checked;
  const list = (d.shares || []).filter((x) => x.type !== "ipc" && (showAdmin || !x.admin))
    .sort((a, b) => (a.admin - b.admin) || a.name.localeCompare(b.name));
  const visible = (d.shares || []).filter((x) => x.type !== "ipc" && !x.admin).length;
  const src = { local: t("srcLocal"), agent: t("srcAgent"), direct: t("srcDirect") }[d.source] || "";
  $("drMeta").innerHTML = `<span>${esc(t("nShares", visible))}</span>${src ? `<span class="src">${esc(src)}</span>` : ""}`;
  let html = "";
  if (tx(d.error)) html += `<div class="dr-error">${esc(tx(d.error))}</div>`;
  if (!list.length && !tx(d.error)) {
    html += `<div class="empty">${ICON.folder}<span>${esc(t("noShares"))}</span><span style="font-size:12px">${esc(t("noSharesHint"))}</span></div>`;
  }
  html += list.map((x, i) => {
    const kind = x.admin ? "admin" : x.type === "print" ? "print" : "disk";
    const ico = x.admin ? ICON.lock : x.type === "print" ? ICON.printer : ICON.folder;
    const sub = x.path ? `<span class="mono">${esc(x.path)}</span>` : esc(x.remark || (x.admin ? t("adminShare") : x.type === "print" ? t("printer") : ""));
    return `<div class="share ${kind}" style="animation-delay:${Math.min(i, 10) * 25}ms">
      <span class="s-ico">${ico}</span>
      <div style="min-width:0"><div class="s-name">${esc(x.name)}</div><div class="s-sub">${sub}</div></div>
      <button class="btn small" data-open="${esc(x.name)}" title="\\\\${esc(d.ip)}\\${esc(x.name)}">${ICON.ext}<span>${esc(t("open"))}</span></button>
    </div>`;
  }).join("");
  $("drBody").innerHTML = html;
}

// Clicking a computer that is blocked (or whose folders cannot be read)
// starts the repair by itself — once per computer per page load.
function maybeAutoFix(ip, d) {
  const m = lastState && (lastState.machines || []).find((x) => x.ip === ip);
  if (!m || m.isSelf || fixAutoTried[ip] || fixIP) return;
  const st = machineState(m);
  const blocked = st === "crit" || st === "off" || !!tx(d.error);
  if (!blocked) return;
  fixAutoTried[ip] = true;
  fixAccess(ip, true);
}

async function fixAccess(ip, auto) {
  if (lastPipeline && lastPipeline.running) { showFix("bad", t("fixBusy")); return; }
  const self = lastState && lastState.self && lastState.self.ip === ip;
  fixIP = ip;
  fixStart = Date.now() - 1500; // ignore the previous, already finished run
  $("drFix").disabled = true;
  showFix("run", auto ? t("fixAuto") : t("fixing", ""));
  try { await post("/api/connect", self ? {} : { targetIp: ip }); }
  catch (e) { fixIP = null; $("drFix").disabled = false; showFix("bad", t("fixBad", e.message)); }
}

function showFix(kind, text, pct) {
  const el = $("drFixSt");
  el.hidden = false;
  el.className = "dr-fixst" + (kind === "ok" ? " ok" : kind === "bad" ? " bad" : "");
  el.innerHTML = (kind === "run" ? '<i class="spin"></i>' : kind === "ok" ? ICON.ok : ICON.bad) +
    `<span>${esc(text)}</span>` + (kind === "run" && pct != null ? `<span class="bar"><i style="width:${pct}%"></i></span>` : "");
  const svg = el.querySelector("svg");
  if (svg) { svg.style.width = "18px"; svg.style.height = "18px"; svg.style.flex = "none"; svg.style.fill = "none"; svg.style.stroke = "currentColor"; svg.style.strokeWidth = "2.2"; }
}

// Follows the repair pipeline (SSE) while the panel waits on it.
function trackFix(p) {
  if (!fixIP || !p || !p.started || p.started < fixStart) return;
  const self = lastState && lastState.self && lastState.self.ip === fixIP;
  if (!self && p.target && p.target !== fixIP) return;
  const steps = p.steps || [];
  if (p.running) {
    const cur = steps.find((s) => s.status === "running");
    const done = steps.filter((s) => s.status === "done" || s.status === "failed").length;
    showFix("run", t("fixing", cur ? tx(cur.title) : ""), Math.round((100 * done) / (steps.length || 9)));
    return;
  }
  if (!p.done) return;
  const ip = fixIP;
  fixIP = null;
  $("drFix").disabled = false;
  if (p.verified) showFix("ok", t("fixOK"));
  else showFix("bad", t("fixBad", tx(p.summary) || "—"));
  if (drawerIP === ip) openSharesReload(ip);
}

function openSharesReload(ip) {
  fetch("/api/shares?ip=" + encodeURIComponent(ip))
    .then((r) => r.json())
    .then((d) => { if (drawerIP === ip) { drawerData = d; renderDrawer(); } })
    .catch(() => {});
}

function closeDrawer() {
  $("drawer").hidden = true; $("scrim").hidden = true; drawerIP = null;
}

async function openInExplorer(share) {
  if (!drawerIP) return;
  try {
    const r = await post("/api/open", { ip: drawerIP, share: share || "" });
    if (!r.ok) throw new Error(await r.text());
    const d = await r.json();
    toast(t("opened", d.opened));
  } catch (e) {
    toast(t("openFailed", e.message));
  }
}

$("drClose").addEventListener("click", closeDrawer);
$("scrim").addEventListener("click", closeDrawer);
document.addEventListener("keydown", (e) => { if (e.key === "Escape" && !$("drawer").hidden) closeDrawer(); });
$("drAdmin").addEventListener("change", renderDrawer);
$("drOpenRoot").addEventListener("click", () => openInExplorer(""));
$("drFix").addEventListener("click", () => { if (drawerIP) fixAccess(drawerIP, false); });
$("drBody").addEventListener("click", (e) => {
  const b = e.target.closest("[data-open]");
  if (b) openInExplorer(b.dataset.open);
});

function nodeAt(ev) {
  const r = $("topo").getBoundingClientRect();
  const x = ev.clientX - r.left, y = ev.clientY - r.top;
  return hitNodes.find((n) => (x - n.x) ** 2 + (y - n.y) ** 2 <= n.r ** 2);
}
$("topo").addEventListener("mousemove", (ev) => $("topo").classList.toggle("hot", !!nodeAt(ev)));
$("topo").addEventListener("click", (ev) => { const n = nodeAt(ev); if (n) openShares(n.ip); });
$("topo").title = "";

/* ───── sharing account ───── */
function renderAccount() {
  const b = $("acctBody");
  if (!acct) { b.innerHTML = '<div class="skeleton"></div>'; return; }
  let html = "";
  if (tx(acct.error)) html += `<div class="acct-err">${esc(tx(acct.error))}</div>`;
  if (!acct.configured) {
    html += `<ul class="acct-points">${["acctP1", "acctP2", "acctP3", "acctP4"].map((k) => `<li>${esc(t(k))}</li>`).join("")}</ul>
      <button class="btn primary acct-cta" id="acctCreate" ${acctBusy ? "disabled" : ""}>${acctBusy ? '<i class="spin"></i>' + esc(t("acctCreating")) : esc(t("acctCreate"))}</button>
      <p class="acct-note">${esc(t("acctChannel", acct.paired))}</p>`;
  } else {
    html += `<dl class="acct-kv">
        <dt>${esc(t("acctUser"))}</dt><dd>NetFixShare</dd><span></span>
        <dt>${esc(t("acctPassword"))}</dt><dd id="acctPw">${acctPw ? esc(acctPw) : "••••••••••••••••••••••••"}</dd>
        <span style="display:flex;gap:6px">${acctPw
          ? `<button class="btn small" id="acctCopy">${esc(t("acctCopy"))}</button><button class="btn small ghost" id="acctHide">${esc(t("acctHide"))}</button>`
          : `<button class="btn small" id="acctShow">${esc(t("acctShow"))}</button>`}</span>
      </dl>
      <p class="acct-note">${esc(t("acctManual"))}</p>`;
    html += (acct.machines || []).map((m) => {
      const st = m.ok ? ["ok", t("acctOK")] : m.hasAgent ? ["wait", t("acctWait")] : ["na", t("acctNA")];
      return `<div class="acct-row"><span class="who"><b>${esc(m.name || m.ip)}${m.isSelf ? " · " + esc(t("thisComputer")) : ""}</b><span>${esc(m.ip)}</span></span>
        <span class="st ${st[0]}">${st[0] === "ok" ? "✓ " : ""}${esc(st[1])}</span></div>`;
    }).join("");
    html += `<div class="acct-actions">
        <span class="acct-note">${esc(t("acctChannel", acct.paired))}</span>
        <button class="btn small danger" id="acctRemove" ${acctBusy ? "disabled" : ""}>${esc(t("acctRemove"))}</button>
      </div>`;
  }
  b.innerHTML = html;
}

async function accountAction(url) {
  acctBusy = true; renderAccount();
  try {
    const r = await post(url);
    acct = await r.json();
  } catch (e) { toast(e.message); }
  acctBusy = false; acctPw = null;
  $("acctDot").classList.toggle("on", !!(acct && acct.configured));
  renderAccount(); fetchState();
}

$("btnAccount").addEventListener("click", () => { acctPw = null; renderAccount(); $("acctModal").showModal(); fetchAccount(); });
$("acctClose").addEventListener("click", () => { acctPw = null; $("acctModal").close(); });
$("acctModal").addEventListener("close", () => { acctPw = null; });
$("acctModal").addEventListener("click", async (e) => {
  if (e.target === $("acctModal")) { $("acctModal").close(); return; }
  const id = e.target.closest("button") && e.target.closest("button").id;
  if (id === "acctCreate") accountAction("/api/account/setup");
  if (id === "acctRemove" && confirm(t("acctRemoveQ"))) accountAction("/api/account/remove");
  if (id === "acctShow") {
    try { acctPw = (await (await post("/api/account/password")).json()).password; } catch (_) {}
    renderAccount();
  }
  if (id === "acctHide") { acctPw = null; renderAccount(); }
  if (id === "acctCopy" && acctPw) {
    try { await navigator.clipboard.writeText(acctPw); toast(t("acctCopied")); } catch (_) {}
  }
});

/* ───── SSE ───── */
function setLive(up) {
  sseUp = up;
  $("live").classList.toggle("down", !up);
  $("live").querySelector("span").textContent = t(up ? "live" : "reconnecting");
}
function connectSSE() {
  const es = new EventSource("/api/events");
  es.addEventListener("machine", debounce(fetchState, 250));
  es.addEventListener("snapshot", debounce(fetchState, 250));
  es.addEventListener("pipeline", (e) => { try { renderPipeline(JSON.parse(e.data)); } catch (_) {} });
  es.addEventListener("log", (e) => { try { appendLog(JSON.parse(e.data)); } catch (_) {} });
  es.addEventListener("update", (e) => { try { renderUpdate(JSON.parse(e.data)); } catch (_) {} });
  es.onerror = () => setLive(false);
  es.onopen = () => { if (!sseUp) fetchState(); setLive(true); };
}
function debounce(fn, ms) { let h; return () => { clearTimeout(h); h = setTimeout(fn, ms); }; }

let toastTimer;
function toast(msg) {
  const el = $("toast"); el.textContent = msg; el.classList.add("show");
  clearTimeout(toastTimer); toastTimer = setTimeout(() => el.classList.remove("show"), 2200);
}

/* ───── actions ───── */
async function post(url, body) {
  return fetch(url, { method: "POST", headers: { "Content-Type": "application/json" }, body: body ? JSON.stringify(body) : "{}" });
}
$("btnConnect").addEventListener("click", async () => { await post("/api/connect"); toast(t("toastRepair")); fetchState(); });
$("btnDiag").addEventListener("click", async () => { await post("/api/diag"); toast(t("toastDiag")); });
$("btnScan").addEventListener("click", async () => { await post("/api/scan"); toast(t("toastScan")); });
$("machines").addEventListener("click", async (ev) => {
  const sh = ev.target.closest("[data-shares]");
  if (sh) { openShares(sh.dataset.shares); return; }
  const b = ev.target.closest("[data-repair]");
  if (!b) return;
  await post("/api/connect", { targetIp: b.dataset.repair });
  toast(t("toastRepair"));
});
$("btnAddPeer").addEventListener("click", () => $("peerModal").showModal());
// type="button": a submit here would hit the required-IP validation first.
$("peerCancel").addEventListener("click", () => $("peerModal").close());
// Clicking the dimmed backdrop also closes it.
$("peerModal").addEventListener("click", (ev) => { if (ev.target === $("peerModal")) $("peerModal").close(); });
$("peerSubmit").addEventListener("click", async (ev) => {
  ev.preventDefault();
  const ip = $("peerIp").value.trim(), name = $("peerName").value.trim();
  if (!ip) { $("peerIp").focus(); return; }
  await post("/api/peers", { ip, name });
  $("peerModal").close(); $("peerIp").value = ""; $("peerName").value = "";
  toast(t("toastAdded")); fetchState();
});
document.querySelectorAll(".lang button").forEach((b) => b.addEventListener("click", () => {
  lang = b.dataset.lang;
  try { localStorage.setItem("netfix.lang.v2", lang); } catch (_) {}
  applyLang();
}));
document.querySelectorAll("#issueFilters .chip").forEach((c) => c.addEventListener("click", () => {
  document.querySelectorAll("#issueFilters .chip").forEach((x) => x.classList.toggle("active", x === c));
  issueFilter = c.dataset.sev;
  if (lastState) renderIssues(lastState.issues || []);
}));
document.querySelectorAll("#logFilters .chip").forEach((c) => c.addEventListener("click", () => {
  document.querySelectorAll("#logFilters .chip").forEach((x) => x.classList.toggle("active", x === c));
  logFilter = c.dataset.lvl; $("log").innerHTML = ""; loadLogs();
}));

/* ───── boot ───── */
applyLang();
loadFixNames().then(fetchState);
loadLogs();
connectSSE();
setInterval(fetchState, 15000);
(function loop() { renderTopology(); requestAnimationFrame(loop); })();
