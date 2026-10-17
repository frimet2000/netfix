// Package api serves the local web UI and the JSON/SSE API the browser uses.
package api

import (
	"context"
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"strings"
	"time"

	"netfix/internal/agent"
	"netfix/internal/config"
	"netfix/internal/diag"
	"netfix/internal/event"
	"netfix/internal/fix"
	"netfix/internal/log"
)

//go:embed ui
var uiFS embed.FS

// Server is the loopback HTTP server.
type Server struct {
	ag   *agent.Agent
	lg   *log.Logger
	bus  *event.Bus
	addr string
	ln   net.Listener
}

func New(ag *agent.Agent, lg *log.Logger, bus *event.Bus, port int) *Server {
	return &Server{
		ag:   ag,
		lg:   lg,
		bus:  bus,
		addr: fmt.Sprintf("127.0.0.1:%d", port),
	}
}

// Start binds and serves; returns the actual address (port may be 0).
func (s *Server) Start(ctx context.Context) error {
	ln, err := net.Listen("tcp", s.addr)
	if err != nil {
		return fmt.Errorf("ui listen %s: %w", s.addr, err)
	}
	s.ln = ln
	s.lg.Info("ui", "UI available at http://%s", ln.Addr().String())

	mux := http.NewServeMux()
	mux.HandleFunc("/api/state", s.handleState)
	mux.HandleFunc("/api/events", s.handleEvents)
	mux.HandleFunc("/api/connect", s.handleConnect)
	mux.HandleFunc("/api/scan", s.handleScan)
	mux.HandleFunc("/api/diag", s.handleDiag)
	mux.HandleFunc("/api/log", s.handleLog)
	mux.HandleFunc("/api/peers", s.handlePeers)
	mux.HandleFunc("/api/probe", s.handleProbe)
	mux.HandleFunc("/api/update/stage", s.handleUpdateStage)
	mux.HandleFunc("/api/shares", s.handleShares)
	mux.HandleFunc("/api/account", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, s.ag.AccountStatus()) })
	mux.HandleFunc("/api/account/setup", s.postOnly(func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		writeJSON(w, s.ag.SetupAccount(ctx))
	}))
	mux.HandleFunc("/api/account/remove", s.postOnly(func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		writeJSON(w, s.ag.RemoveAccount(ctx))
	}))
	// POST, not GET, so the password never sits in a URL or browser history.
	mux.HandleFunc("/api/account/password", s.postOnly(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]string{"user": "NetFixShare", "password": s.ag.SharePassword()})
	}))
	mux.HandleFunc("/api/open", s.handleOpen)
	mux.HandleFunc("/api/fixes", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, fix.Catalog()) })

	// Static UI.
	sub, err := fs.Sub(uiFS, "ui")
	if err != nil {
		return err
	}
	mux.Handle("/", http.FileServer(http.FS(sub)))

	srv := &http.Server{Handler: localOnly(ln.Addr().(*net.TCPAddr).Port, mux)}
	go func() {
		<-ctx.Done()
		shCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(shCtx)
	}()
	go func() {
		if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
			s.lg.Error("ui", "http server stopped: %v", err)
		}
	}()
	return nil
}

// Addr returns the bound address (after Start).
func (s *Server) Addr() string {
	if s.ln != nil {
		return s.ln.Addr().String()
	}
	return s.addr
}

// localOnly lets only the NetFix page itself drive the API. The agent runs
// as SYSTEM and the API can repair, update and open folders, so:
//   - Host must be 127.0.0.1/localhost:port — defeats DNS rebinding;
//   - a cross-site Origin / Sec-Fetch-Site is refused — a web page the user
//     visits cannot trigger actions (there are deliberately no CORS headers);
//   - POST bodies must be JSON, which browsers never send cross-site
//     without a preflight that this server does not grant.
func localOnly(port int, next http.Handler) http.Handler {
	hosts := map[string]bool{
		fmt.Sprintf("127.0.0.1:%d", port): true,
		fmt.Sprintf("localhost:%d", port): true,
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !hosts[strings.ToLower(r.Host)] {
			http.Error(w, "forbidden host", http.StatusForbidden)
			return
		}
		if o := r.Header.Get("Origin"); o != "" && o != "http://"+r.Host {
			http.Error(w, "cross-origin request refused", http.StatusForbidden)
			return
		}
		if sf := r.Header.Get("Sec-Fetch-Site"); sf != "" && sf != "same-origin" && sf != "none" {
			http.Error(w, "cross-site request refused", http.StatusForbidden)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
				http.Error(w, "JSON body required", http.StatusUnsupportedMediaType)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) handleState(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, s.ag.StateSnapshot())
}

// handleEvents streams Server-Sent Events; the UI reconnects automatically.
func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "stream unsupported", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	ch, unsub := s.bus.Subscribe(64)
	defer unsub()

	// Immediate hello so the client knows the stream is alive.
	fmt.Fprintf(w, "event: hello\ndata: {\"ok\":true}\n\n")
	flusher.Flush()

	// Heartbeat ticker keeps proxies/browsers from idling the stream.
	tick := time.NewTicker(15 * time.Second)
	defer tick.Stop()

	ctx := r.Context()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			fmt.Fprintf(w, ": ping\n\n")
			flusher.Flush()
		case ev, open := <-ch:
			if !open {
				return
			}
			data, err := json.Marshal(ev.Data)
			if err != nil {
				continue
			}
			fmt.Fprintf(w, "event: %s\ndata: %s\n\n", ev.Type, data)
			flusher.Flush()
		}
	}
}

// handleConnect triggers the "create connection" pipeline.
func (s *Server) handleConnect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		TargetIP string `json:"targetIp"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	// NB: the HTTP request context dies when the response is written, so the
	// pipeline must run on a detached context (tied to process lifetime).
	// No explicit target = the main button: repair every joined machine.
	if strings.TrimSpace(body.TargetIP) == "" {
		s.ag.ConnectAll(context.Background())
	} else {
		go s.ag.Connect(context.Background(), body.TargetIP)
	}
	writeJSON(w, map[string]any{"started": true})
}

// handleScan forces an immediate subnet sweep.
func (s *Server) handleScan(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	go func() {
		s.ag.ScanNow(context.Background())
	}()
	writeJSON(w, map[string]any{"scan": "started"})
}

// handleDiag forces a local diagnostic run.
func (s *Server) handleDiag(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	go s.ag.RunLocalDiag(context.Background())
	writeJSON(w, map[string]any{"diag": "started"})
}

func (s *Server) handleLog(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, s.lg.Tail(200))
}

// handlePeers lists/adds configured peers (manual pairing by IP).
func (s *Server) handlePeers(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, s.ag.Cfg.SnapshotPeers())
	case http.MethodPost:
		var p struct {
			IP   string `json:"ip"`
			Name string `json:"name"`
		}
		if err := json.NewDecoder(r.Body).Decode(&p); err != nil || strings.TrimSpace(p.IP) == "" {
			http.Error(w, "ip required", http.StatusBadRequest)
			return
		}
		p.IP = strings.TrimSpace(p.IP)
		port := s.ag.Cfg.AgentPort
		s.ag.Cfg.AddPeer(config.Peer{
			IP: p.IP, Name: p.Name, Manual: true, AddedAt: time.Now().Unix(),
			Addr: fmt.Sprintf("%s:%d", p.IP, port),
		})
		if err := s.ag.Cfg.Save(); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, map[string]any{"added": true})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// handleProbe runs a one-off SMB probe, used by the UI when clicking a host.
func (s *Server) handleProbe(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	var b struct {
		Target string `json:"target"`
	}
	if err := json.NewDecoder(r.Body).Decode(&b); err != nil || b.Target == "" {
		http.Error(w, "target required", http.StatusBadRequest)
		return
	}
	res := diag.ProbeTarget(r.Context(), b.Target)
	writeJSON(w, res)
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

// handleUpdateStage installs a signed build from a local path — build.ps1
// uses it to hand a fresh build to the installed agent, which then spreads it
// to every peer. The UI listens on loopback only, and the build must carry a
// valid release signature, so a local caller cannot install anything else.
func (s *Server) handleUpdateStage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	if s.ag.Upd == nil {
		http.Error(w, "updates disabled", http.StatusServiceUnavailable)
		return
	}
	var b struct {
		Path string `json:"path"`
	}
	if err := json.NewDecoder(r.Body).Decode(&b); err != nil || b.Path == "" {
		http.Error(w, "path required", http.StatusBadRequest)
		return
	}
	if err := s.ag.Upd.StageFile(b.Path); err != nil {
		http.Error(w, err.Error(), http.StatusUnprocessableEntity)
		return
	}
	writeJSON(w, map[string]any{"staged": true})
}

// handleShares lists the shared folders of one known computer.
func (s *Server) handleShares(w http.ResponseWriter, r *http.Request) {
	ip := strings.TrimSpace(r.URL.Query().Get("ip"))
	if ip == "" {
		http.Error(w, "ip required", http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	list, err := s.ag.Shares(ctx, ip)
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	writeJSON(w, list)
}

// handleOpen opens \\ip\share in the signed-in user's Explorer.
func (s *Server) handleOpen(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	var b struct {
		IP    string `json:"ip"`
		Share string `json:"share"`
	}
	if err := json.NewDecoder(r.Body).Decode(&b); err != nil || b.IP == "" {
		http.Error(w, "ip required", http.StatusBadRequest)
		return
	}
	unc, err := s.ag.OpenShare(strings.TrimSpace(b.IP), b.Share)
	if err != nil {
		http.Error(w, err.Error(), http.StatusUnprocessableEntity)
		return
	}
	writeJSON(w, map[string]any{"opened": unc})
}

func (s *Server) postOnly(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		h(w, r)
	}
}
