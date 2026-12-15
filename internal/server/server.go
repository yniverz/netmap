// Package server keeps the model fresh and serves it with the web UI.
package server

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/yniverz/netmap/internal/checks"
	"github.com/yniverz/netmap/internal/facts"
	"github.com/yniverz/netmap/internal/model"
	"github.com/yniverz/netmap/internal/netbird"
	"github.com/yniverz/netmap/internal/overlay"
	"github.com/yniverz/netmap/internal/paths"
	"github.com/yniverz/netmap/internal/proxmox"
)

type Config struct {
	NetBird     *netbird.Client
	Proxmox     *proxmox.Client // optional
	Core        *paths.Core     // optional: monitoring
	OverlayPath string
	// OverlayInline, when set, is the overlay itself (from NETMAP_OVERLAY_YAML) and wins over OverlayPath.
	OverlayInline string
	DataDir       string
	SyncInterval  time.Duration
	ProxyKey      string
	Version       string
	Web           fs.FS
	Log           *slog.Logger
}

type Status struct {
	OK           bool      `json:"ok"`
	Error        string    `json:"error,omitempty"`
	OverlayError string    `json:"overlay_error,omitempty"`
	SyncedAt     time.Time `json:"synced_at,omitzero"`
	TriedAt      time.Time `json:"tried_at,omitzero"`
	Version      string    `json:"version"`
	Stale        bool      `json:"stale,omitempty"` // showing an older snapshot
}

type Server struct {
	cfg     Config
	started time.Time

	mu    sync.RWMutex
	snap  *netbird.Snapshot
	pve   []proxmox.Cluster
	ov    *overlay.Overlay
	ovMod time.Time
	// inline overlay parsed once (it can only change with a restart)
	ovInlineDone bool
	model        *model.Model
	modelJSON    []byte
	status       Status
	dns          model.DNSInfo // looked up for deriving (refreshed every 10 min)
	derived      []string      // what the last build derived instead of the overlay

	syncMu  sync.Mutex
	trigger chan chan struct{}
}

// Model returns the current map (nil before the first sync).
func (s *Server) Model() *model.Model {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.model
}

func New(cfg Config) *Server {
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	s := &Server{cfg: cfg, trigger: make(chan chan struct{}), ov: &overlay.Overlay{}, started: time.Now()}
	s.status.Version = cfg.Version
	s.loadPersisted()
	return s
}

func (s *Server) snapshotPath() string {
	if s.cfg.DataDir == "" {
		return ""
	}
	return filepath.Join(s.cfg.DataDir, "snapshot.json")
}

// loadPersisted shows the last good snapshot right after a restart, until the first sync.
func (s *Server) loadPersisted() {
	p := s.snapshotPath()
	if p == "" {
		return
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return
	}
	var snap netbird.Snapshot
	if pb, err := os.ReadFile(filepath.Join(s.cfg.DataDir, "proxmox.json")); err == nil {
		_ = json.Unmarshal(pb, &s.pve)
	}
	if json.Unmarshal(b, &snap) == nil {
		s.snap = &snap
		s.status.Stale = true
		s.loadOverlay(true)
		s.rebuild()
	}
}

func (s *Server) persist(snap *netbird.Snapshot) {
	p := s.snapshotPath()
	if p == "" {
		return
	}
	writeJSON(p, snap)
	writeJSON(filepath.Join(s.cfg.DataDir, "proxmox.json"), s.pve)
}

func writeJSON(p string, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		return
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err == nil {
		_ = os.Rename(tmp, p)
	}
}

// loadOverlay re-reads the overlay when it changed. A broken file keeps the last good one.
func (s *Server) loadOverlay(force bool) (changed bool) {
	if s.cfg.OverlayInline != "" {
		if !force && s.ovInlineDone {
			return false
		}
		s.ovInlineDone = true
		ov, err := overlay.Parse([]byte(s.cfg.OverlayInline))
		if err != nil {
			s.status.OverlayError = err.Error()
			s.cfg.Log.Warn("overlay from NETMAP_OVERLAY_YAML not loaded", "err", err)
			return true
		}
		s.status.OverlayError = ""
		s.ov = ov
		return true
	}
	path := s.cfg.OverlayPath
	if path == "" {
		return false
	}
	fi, err := os.Stat(path)
	var mod time.Time
	if err == nil {
		mod = fi.ModTime()
	}
	if !force && mod.Equal(s.ovMod) {
		return false
	}
	s.ovMod = mod
	ov, err := overlay.Load(path)
	if err != nil {
		s.status.OverlayError = err.Error()
		s.cfg.Log.Warn("overlay not loaded, keeping the previous one", "err", err)
		return true
	}
	s.status.OverlayError = ""
	s.ov = ov
	return true
}

func (s *Server) rebuild() {
	if s.snap == nil {
		return
	}
	var learned facts.Learned
	if s.cfg.Core != nil {
		learned = s.cfg.Core.Learned()
	}
	// what the probes and the live data say, wherever the overlay doesn't say it itself
	dov, pve, notes := model.Derive(s.ov, s.snap, s.pve, learned, s.dns)
	s.derived = notes
	ov := model.Expand(dov, s.snap, pve) // the lean format: expanded with the live data, for map and checks
	m := model.Build(s.snap, ov, pve)
	if s.cfg.Core != nil {
		s.cfg.Core.SetModel(m, dov) // the overlay as written (+ derived): the lean format keeps the monitoring keys
	}
	if s.status.OverlayError != "" {
		m.Findings = append([]model.Finding{{Level: "warn", Text: "Overlay file has an error, showing the last good version: " + s.status.OverlayError}}, m.Findings...)
	}
	b, err := json.Marshal(m)
	if err != nil {
		s.cfg.Log.Error("encode model", "err", err)
		return
	}
	s.model, s.modelJSON = m, b
}

func (s *Server) syncOnce(ctx context.Context) {
	s.syncMu.Lock()
	defer s.syncMu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	snap, err := s.cfg.NetBird.Fetch(ctx)
	var pve []proxmox.Cluster
	if s.cfg.Proxmox != nil {
		pve = s.cfg.Proxmox.FetchAll(ctx)
	}
	s.mu.Lock()
	s.mergeProxmox(pve)
	defer s.mu.Unlock()
	s.status.TriedAt = time.Now().UTC()
	s.loadOverlay(true)
	if err != nil {
		s.status.OK = false
		s.status.Error = err.Error()
		s.status.Stale = s.snap != nil
		s.cfg.Log.Warn("NetBird sync failed", "err", err)
		s.rebuild()
		return
	}
	s.snap = snap
	s.status = Status{OK: true, SyncedAt: snap.FetchedAt, TriedAt: s.status.TriedAt, Version: s.cfg.Version, OverlayError: s.status.OverlayError}
	s.rebuild()
	s.persist(snap)
}

// mergeProxmox keeps the last good data of a cluster whose read failed (marked with the error).
func (s *Server) mergeProxmox(fresh []proxmox.Cluster) {
	if fresh == nil {
		return
	}
	old := map[string]proxmox.Cluster{}
	for _, c := range s.pve {
		old[c.Name] = c
	}
	for i, c := range fresh {
		if c.Error != "" {
			s.cfg.Log.Warn("Proxmox read failed", "cluster", c.Name, "err", c.Error)
			if o, ok := old[c.Name]; ok && len(o.Nodes) > 0 {
				o.Error = c.Error
				fresh[i] = o
			}
		}
	}
	s.pve = fresh
}

// Run syncs now and then every SyncInterval; overlay edits apply within a few seconds.
func (s *Server) Run(ctx context.Context) {
	s.syncOnce(ctx)
	go s.lookups(ctx)
	tick := time.NewTicker(s.cfg.SyncInterval)
	watch := time.NewTicker(3 * time.Second)
	defer tick.Stop()
	defer watch.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			s.syncOnce(ctx)
		case done := <-s.trigger:
			s.syncOnce(ctx)
			close(done)
		case <-watch.C:
			s.mu.Lock()
			if s.loadOverlay(false) {
				s.rebuild()
			}
			s.mu.Unlock()
		}
	}
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok"))
	})
	// for an outside watchdog (e.g. an uptime service): "ok" only while the map syncs, checks are measured
	// and notifications go out; 503 and short reasons otherwise. Like /healthz it needs no proxy key, so it
	// can be let past an SSO proxy on its own.
	mux.HandleFunc("GET /healthz/monitor", func(w http.ResponseWriter, r *http.Request) {
		var why []string
		s.mu.RLock()
		st := s.status
		s.mu.RUnlock()
		limit := max(5*s.cfg.SyncInterval, 5*time.Minute)
		// one failed sync is no reason (the next one usually works): only a map older than 5 intervals
		if st.SyncedAt.IsZero() && time.Since(s.started) > limit || !st.SyncedAt.IsZero() && time.Since(st.SyncedAt) > limit {
			why = append(why, "NetBird sync failing")
		}
		if s.cfg.Core != nil {
			why = append(why, s.cfg.Core.Health(time.Now())...)
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		if len(why) > 0 {
			w.WriteHeader(http.StatusServiceUnavailable)
			w.Write([]byte("fail: " + strings.Join(why, "; ") + "\n"))
			return
		}
		w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("GET /api/model", s.handleModel)
	mux.HandleFunc("GET /api/v1/learned", func(w http.ResponseWriter, r *http.Request) {
		s.mu.RLock()
		out := map[string]any{"derived": s.derived, "dns": s.dns}
		s.mu.RUnlock()
		if s.cfg.Core != nil {
			out["core"] = s.cfg.Core.LearnedView()
		}
		writeJSONResp(w, out)
	})
	mux.HandleFunc("POST /api/sync", s.handleSync)
	if s.cfg.Core != nil {
		s.cfg.Core.ProbeRoutes(mux)
		s.cfg.Core.WorkerRoutes(mux)
		s.cfg.Core.UIRoutes(mux, writeOK)
	}
	mux.HandleFunc("GET /internal", func(w http.ResponseWriter, r *http.Request) {
		http.ServeFileFS(w, r, s.cfg.Web, "config.html") // the NetBird configuration map ("Internal")
	})
	mux.HandleFunc("GET /config", func(w http.ResponseWriter, r *http.Request) { // old address
		http.Redirect(w, r, "internal", http.StatusMovedPermanently)
	})
	mux.Handle("GET /", http.FileServerFS(s.cfg.Web))
	return s.auth(securityHeaders(mux))
}

func (s *Server) auth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// probes authenticate with their own bearer token (checked in the handlers)
		if s.cfg.ProxyKey != "" && r.URL.Path != "/healthz" && r.URL.Path != "/healthz/monitor" && !strings.HasPrefix(r.URL.Path, "/api/probe/") && !strings.HasPrefix(r.URL.Path, "/api/worker/") {
			got := r.Header.Get("X-Netmap-Key")
			if subtle.ConstantTimeCompare([]byte(got), []byte(s.cfg.ProxyKey)) != 1 {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'")
		next.ServeHTTP(w, r)
	})
}

func (s *Server) handleModel(w http.ResponseWriter, r *http.Request) {
	s.mu.RLock()
	body, st := s.modelJSON, s.status
	s.mu.RUnlock()
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	stJSON, _ := json.Marshal(st)
	if body == nil {
		body = []byte("null")
	}
	w.Write([]byte(`{"status":`))
	w.Write(stJSON)
	w.Write([]byte(`,"model":`))
	w.Write(body)
	w.Write([]byte("}"))
}

func (s *Server) handleSync(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-Netmap") != "1" {
		http.Error(w, "missing X-Netmap header", http.StatusBadRequest)
		return
	}
	done := make(chan struct{})
	select {
	case s.trigger <- done:
	case <-r.Context().Done():
		return
	}
	select {
	case <-done:
	case <-time.After(70 * time.Second):
	case <-r.Context().Done():
		return
	}
	s.handleModel(w, r)
}

func writeJSONResp(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	json.NewEncoder(w).Encode(v)
}

// writeOK guards changing requests with the X-Netmap header (CSRF).
func writeOK(w http.ResponseWriter, r *http.Request) bool {
	if r.Header.Get("X-Netmap") != "1" {
		http.Error(w, "missing X-Netmap header", http.StatusBadRequest)
		return false
	}
	return true
}

// ErrNoToken is returned by config loading when no NetBird token is configured.
var ErrNoToken = errors.New("no NetBird token: set NETMAP_NETBIRD_TOKEN or NETMAP_NETBIRD_TOKEN_FILE")

// lookups refreshes the DNS answers Derive works with: now (after the first sync), after 2 min (the probes have
// reported by then) and every 10 min.
func (s *Server) lookups(ctx context.Context) {
	wait := 2 * time.Minute
	for {
		s.lookupOnce(ctx)
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		wait = 10 * time.Minute
	}
}

func (s *Server) lookupOnce(ctx context.Context) {
	s.mu.RLock()
	snap := s.snap
	s.mu.RUnlock()
	var learned facts.Learned
	if s.cfg.Core != nil {
		learned = s.cfg.Core.Learned()
	}
	names, zones := model.DNSNames(snap, learned)
	d := model.DNSInfo{A: map[string][]string{}, MX: map[string][]string{}, Open: map[string]bool{}}
	for _, n := range names {
		c, cancel := context.WithTimeout(ctx, 5*time.Second)
		if ips, err := checks.Lookup4(c, n); err == nil {
			d.A[n] = ips
		}
		cancel()
	}
	for _, z := range zones {
		c, cancel := context.WithTimeout(ctx, 5*time.Second)
		mx, err := checks.LookupMX(c, z)
		cancel()
		if err != nil || len(mx) == 0 {
			continue
		}
		d.MX[z] = mx
		for _, h := range mx {
			if _, ok := d.A[h]; ok {
				continue
			}
			c, cancel := context.WithTimeout(ctx, 5*time.Second)
			if ips, err := checks.Lookup4(c, h); err == nil {
				d.A[h] = ips
			}
			cancel()
		}
	}
	for _, hp := range model.MailProbes(d) {
		host, port, _ := net.SplitHostPort(hp)
		ips := d.A[host]
		if len(ips) == 0 {
			continue
		}
		if c, err := (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "tcp", net.JoinHostPort(ips[0], port)); err == nil {
			c.Close()
			d.Open[hp] = true
		}
	}
	s.mu.Lock()
	s.dns = d
	s.rebuild()
	s.mu.Unlock()
}
