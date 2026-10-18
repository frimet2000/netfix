// NetFix agent — runs as a Windows service or console process, serving the
// local control-room UI and talking to peer agents over the bypass channel.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/eventlog"

	"netfix/internal/agent"
	"netfix/internal/api"
	"netfix/internal/config"
	"netfix/internal/event"
	"netfix/internal/fix"
	"netfix/internal/install"
	"netfix/internal/log"
	"netfix/internal/update"
)

const svcName = "NetFixAgent"

func main() {
	var (
		install   = flag.Bool("install", false, "install as Windows service and start it (silent)")
		uninstall = flag.Bool("uninstall", false, "stop and remove the Windows service")
		info      = flag.Bool("info", false, "print node info (id, name, ip, ports) and exit")
		dryRun    = flag.Bool("dry-run", false, "log fixes instead of executing them")
		dataDir   = flag.String("data", config.DefaultDataDir(), "data/config directory")
		noSweep   = flag.Bool("no-sweep", false, "disable subnet sweep")
		silent    = flag.Bool("silent", false, "with -uninstall: no prompts or dialogs")
		purge     = flag.Bool("purge", false, "with -uninstall: also delete config and logs")
	)
	flag.Parse()

	switch {
	case *install:
		os.Exit(doInstall(*dataDir))
	case *uninstall:
		os.Exit(doUninstall(*dataDir, *silent, *purge))
	case *info:
		doInfo(*dataDir)
		return
	}

	waitForPreviousInstance()
	if *dryRun {
		fix.SetDryRun(true)
	}
	dir := *dataDir
	// Under the service: lock the data folder down (and repair files whose
	// permissions an older version broke) BEFORE reading the config.
	if isSvc, _ := svc.IsWindowsService(); isSvc {
		if err := restrictDataDir(dir); err != nil {
			fmt.Fprintln(os.Stderr, "restricting data folder:", err)
		}
	}
	cfg, err := config.Load(filepath.Join(dir, "config.json"))
	if err != nil {
		fmt.Fprintln(os.Stderr, "config load failed:", err)
		os.Exit(1)
	}
	if *noSweep {
		cfg.ScanSubnet = false
		_ = cfg.Save()
	}
	fix.SetAgentPort(cfg.AgentPort)

	run := func(ctx context.Context) {
		runAgent(ctx, cfg, dir)
	}

	// Detect execution under the Windows service control manager.
	isSvc, err := svc.IsWindowsService()
	if err == nil && isSvc {
		if el, e := eventlog.Open(svcName); e == nil {
			defer el.Close()
		}
		os.Setenv("NETFIX_SERVICE", "1")
		svc.Run(svcName, &winService{run: run})
		return
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	run(ctx)
}

// winService adapts the agent to the SCM lifecycle.
type winService struct{ run func(context.Context) }

func (s *winService) Execute(args []string, r <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	const cmds = svc.AcceptStop | svc.AcceptShutdown
	status <- svc.Status{State: svc.StartPending}

	// Stop/Shutdown cancels this context, which shuts every listener and
	// loop down so the process exits and releases netfix.exe promptly.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		s.run(ctx)
		close(done)
	}()
	status <- svc.Status{State: svc.Running, Accepts: cmds}

	for {
		select {
		case sr := <-r:
			switch sr.Cmd {
			case svc.Interrogate:
				status <- sr.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending}
				cancel()
				// give the agent time to shut listeners cleanly
				select {
				case <-done:
				case <-time.After(6 * time.Second):
				}
				return false, 0
			}
		case <-done:
			return false, 1
		}
	}
}

func runAgent(ctx context.Context, cfg *config.Config, dir string) {
	lg := log.New(dir, 400)
	defer lg.Close()
	bus := event.NewBus()

	// Forward every log line to SSE subscribers.
	lg.SetHook(func(e log.Entry) {
		bus.Publish("log", e)
	})

	ag := agent.New(cfg, lg, bus)
	apiSrv := api.New(ag, lg, bus, cfg.UIPort)

	// Auto-update: serve this build to peers, pull newer signed builds.
	if exe, err := os.Executable(); err == nil {
		upd := update.New(config.Version, exe, update.PublicKey, lg)
		upd.Restart = func() { restartAfterUpdate(exe) }
		upd.OnStatus = func(st update.Status) { bus.Publish("update", st) }
		ag.Upd = upd
		if !upd.Enabled() {
			lg.Warn("update", "no release key compiled in — automatic updates are off (build with build.ps1)")
		}
		go func() { // keep the previous exe until this one has proven it runs
			select {
			case <-ctx.Done():
			case <-time.After(2 * time.Minute):
				upd.CleanupOld()
			}
		}()
	}

	fix.SetLogger(lg)
	if os.Getenv("NETFIX_SERVICE") == "1" {
		// Self-heal the firewall on every start (also after auto-updates):
		// our allow rules present, nothing blocking netfix.exe.
		go func() {
			if err := install.OpenFirewall(); err != nil {
				lg.Warn("main", "firewall rules: %v", err)
			}
			if exe, err := os.Executable(); err == nil {
				// After an automatic update: current version in Installed
				// apps, icon and Start-menu shortcut up to date.
				if err := install.RefreshBranding(exe, config.Version, fmt.Sprintf("http://127.0.0.1:%d/", cfg.UIPort)); err != nil {
					lg.Warn("main", "refreshing app entry/shortcuts: %v", err)
				}
				if n, err := install.RemoveBlockRules(exe); err != nil {
					lg.Warn("main", "checking firewall block rules: %v", err)
				} else if n > 0 {
					lg.Info("main", "removed %d firewall rule(s) that blocked NetFix", n)
				}
			}
		}()
	}

	lg.Info("main", "NetFix %s started — node %s, name %s", config.Version, cfg.NodeID[:8], cfg.NodeName)

	// Peer server needs the derived key path; agent wires it.
	if err := ag.StartPeerServer(ctx); err != nil {
		lg.Error("main", "peer server failed to start: %v", err)
	}
	if err := apiSrv.Start(ctx); err != nil {
		lg.Error("main", "UI server failed to start: %v", err)
		os.Exit(1)
	}
	ag.Start(ctx)

	// Open the UI once in console/first-run context (never in service mode).
	openUIOnce(cfg, apiSrv.Addr(), dir)

	<-ctx.Done()
	lg.Info("main", "shutting down on request")
}

func openUIOnce(cfg *config.Config, addr string, dir string) {
	if os.Getenv("NETFIX_SERVICE") == "1" || os.Getenv("NETFIX_NO_OPEN") == "1" {
		return
	}
	marker := filepath.Join(dir, "ui-opened")
	if _, err := os.Stat(marker); err == nil {
		return
	}
	openBrowser("http://" + addr)
	_ = os.WriteFile(marker, []byte(time.Now().String()), 0o644)
}

// ---- info ----

func doInfo(dir string) {
	cfg, err := config.Load(filepath.Join(dir, "config.json"))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	ips := localIPs()
	fmt.Printf("NetFix agent info\n  version:  %s\n  nodeId:   %s\n  nodeName: %s\n  agent:    :%d\n  ui:       http://127.0.0.1:%d\n  ips:      %v\n",
		config.Version, cfg.NodeID, cfg.NodeName, cfg.AgentPort, cfg.UIPort, ips)
}

// ---- service install / uninstall (silent) ----

// doInstall registers this exe as the LocalSystem service. NetFixSetup.exe
// copies the exe into Program Files first and then calls this.
func doInstall(dir string) int {
	if !install.IsElevated() {
		fmt.Fprintln(os.Stderr, "install requires administrator rights")
		return 740 // ERROR_ELEVATION_REQUIRED
	}
	exe, err := os.Executable()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	// Ensure config exists before service start.
	if _, err := config.Load(filepath.Join(dir, "config.json")); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if err := install.OpenFirewall(); err != nil {
		fmt.Fprintln(os.Stderr, "firewall:", err)
	}
	if err := install.InstallService(exe); err != nil {
		fmt.Fprintln(os.Stderr, "service install:", err)
		return 1
	}
	_ = eventlog.InstallAsEventCreate(svcName, eventlog.Error|eventlog.Warning|eventlog.Info)
	if err := install.RegisterUninstall(exe, config.Version); err != nil {
		fmt.Fprintln(os.Stderr, "uninstall entry:", err)
	}
	fmt.Println("NetFix service installed and started.")
	return 0
}

// doUninstall removes everything the installer created. Launched from
// Settings → Apps it may not be elevated yet, so it asks UAC once.
func doUninstall(dir string, silent, purge bool) int {
	if !install.IsElevated() {
		if silent {
			fmt.Fprintln(os.Stderr, "uninstall requires administrator rights")
			return 740
		}
		exe, _ := os.Executable()
		code, err := install.RunElevated(exe, os.Args[1:])
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		return int(code)
	}
	if err := install.RemoveService(); err != nil {
		fmt.Fprintln(os.Stderr, "service remove:", err)
	}
	_ = eventlog.Remove(svcName)
	install.CloseFirewall()
	install.UnregisterUninstall()
	install.RemoveShortcuts()
	if purge {
		_ = os.RemoveAll(dir)
	}
	if exe, err := os.Executable(); err == nil && strings.EqualFold(filepath.Dir(exe), install.Dir()) {
		_ = install.ScheduleDirRemoval(install.Dir())
	} else {
		_ = os.RemoveAll(install.Dir())
	}
	fmt.Println("NetFix removed.")
	if !silent {
		install.MessageBox("NetFix", "NetFix was removed from this computer.\n\nNetFix הוסר מהמחשב.", false)
	}
	return 0
}
