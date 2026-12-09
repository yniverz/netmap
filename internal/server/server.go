// Package server keeps the model fresh and serves it with the web UI.
package server

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/yniverz/netmap/internal/analyst"
	"github.com/yniverz/netmap/internal/checks"
	"github.com/yniverz/netmap/internal/model"
	"github.com/yniverz/netmap/internal/monitor"
	"github.com/yniverz/netmap/internal/netbird"
	"github.com/yniverz/netmap/internal/overlay"
	"github.com/yniverz/netmap/internal/proxmox"
)

type Config struct {
	NetBird     *netbird.Client
	Proxmox     *proxmox.Client  // optional
	Monitor     *monitor.Monitor // optional
	Analyst     *analyst.Analyst // optional (set later with SetAnalyst)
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

	syncMu  sync.Mutex
	trigger chan chan struct{}
}

// Model returns the current map (nil before the first sync).
func (s *Server) Model() *model.Model {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.model
}

// SetAnalyst enables incident analyses (call before Handler).
func (s *Server) SetAnalyst(a *analyst.Analyst) { s.cfg.Analyst = a }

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
	ov := model.Expand(s.ov, s.snap, s.pve) // the lean format: expanded with the live data, for map and checks
	m := model.Build(s.snap, ov, s.pve)
	if s.cfg.Monitor != nil {
		s.cfg.Monitor.Derive(m, ov)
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
		if s.cfg.Monitor != nil {
			why = append(why, s.cfg.Monitor.Health(time.Now())...)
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
	mux.HandleFunc("POST /api/sync", s.handleSync)
	mux.HandleFunc("GET /api/status", s.handleStatus)
	mux.HandleFunc("GET /api/series", s.handleSeries)
	mux.HandleFunc("GET /api/probe/tasks", s.handleProbeTasks)
	mux.HandleFunc("POST /api/probe/results", s.handleProbeResults)
	mux.HandleFunc("POST /api/probe/routes", s.handleProbeRoutes)
	mux.HandleFunc("GET /api/monitor/overview", s.monitorGet(func(r *http.Request) any { return s.cfg.Monitor.Overview() }))
	mux.HandleFunc("GET /api/monitor/events", s.monitorGet(func(r *http.Request) any {
		q := r.URL.Query()
		limit, _ := strconv.Atoi(q.Get("limit"))
		before, _ := strconv.ParseInt(q.Get("before"), 10, 64)
		return s.cfg.Monitor.Events(q.Get("check"), limit, before)
	}))
	mux.HandleFunc("GET /api/monitor/incidents", s.monitorGet(func(r *http.Request) any {
		q := r.URL.Query()
		limit, _ := strconv.Atoi(q.Get("limit"))
		before, _ := time.Parse(time.RFC3339Nano, q.Get("before"))
		incs := s.cfg.Monitor.Incidents(q.Get("check"), limit, before)
		if s.cfg.Analyst != nil {
			s.cfg.Analyst.Annotate(&incs)
		}
		return incs
	}))
	mux.HandleFunc("GET /api/monitor/analyst", s.handleAnalystInfo)
	mux.HandleFunc("POST /api/monitor/analyse", s.handleAnalyse)
	mux.HandleFunc("GET /api/monitor/analyses/{id}/prompt", s.handleAnalysisPrompt)
	mux.HandleFunc("GET /api/analyst/next", s.handleAnalystNext)
	mux.HandleFunc("POST /api/analyst/result", s.handleAnalystResult)
	mux.HandleFunc("GET /api/monitor/route", s.monitorGet(func(r *http.Request) any {
		return s.cfg.Monitor.Route(r.URL.Query().Get("check"), r.URL.Query().Get("by"))
	}))
	mux.HandleFunc("GET /api/monitor/settings", s.monitorGet(func(r *http.Request) any { return s.cfg.Monitor.Settings() }))
	mux.HandleFunc("PUT /api/monitor/settings", s.handleSettings)
	mux.HandleFunc("POST /api/monitor/mute", s.handleMute)
	mux.HandleFunc("POST /api/monitor/test", s.handleTestNotify)
	mux.HandleFunc("GET /api/monitor/patterns", s.monitorGet(func(r *http.Request) any { return s.cfg.Monitor.Patterns() }))
	mux.HandleFunc("POST /api/monitor/patterns", s.handleMarkExpected)
	mux.HandleFunc("DELETE /api/monitor/patterns/{id}", s.handleDeletePattern)
	mux.HandleFunc("GET /monitor", func(w http.ResponseWriter, r *http.Request) {
		http.ServeFileFS(w, r, s.cfg.Web, "monitor.html") // the monitoring view under a clean path
	})
	mux.Handle("GET /", http.FileServerFS(s.cfg.Web))
	return s.auth(securityHeaders(mux))
}

func (s *Server) auth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// probes authenticate with their own bearer token (checked in the handlers)
		if s.cfg.ProxyKey != "" && r.URL.Path != "/healthz" && r.URL.Path != "/healthz/monitor" && !strings.HasPrefix(r.URL.Path, "/api/probe/") &&
			!strings.HasPrefix(r.URL.Path, "/api/analyst/") { // the analysis worker has its own token too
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

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Monitor == nil {
		writeJSONResp(w, map[string]any{"checks": []any{}, "nodes": map[string]string{}, "services": map[string]string{}})
		return
	}
	writeJSONResp(w, s.cfg.Monitor.Status())
}

var ranges = map[string]time.Duration{"1h": time.Hour, "3h": 3 * time.Hour, "1d": 24 * time.Hour, "7d": 7 * 24 * time.Hour,
	"30d": 30 * 24 * time.Hour, "180d": 180 * 24 * time.Hour, "1y": 365 * 24 * time.Hour, "5y": 5 * 365 * 24 * time.Hour}

func (s *Server) handleSeries(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Monitor == nil {
		http.Error(w, "monitoring is off", http.StatusNotFound)
		return
	}
	d, ok := ranges[r.URL.Query().Get("range")]
	if !ok {
		d = 24 * time.Hour
	}
	now := time.Now()
	pts, step, err := s.cfg.Monitor.Series(r.URL.Query().Get("check"), r.URL.Query().Get("by"), now.Add(-d), now)
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	writeJSONResp(w, map[string]any{"step": int(step.Seconds()), "points": pts})
}

func (s *Server) probeAuth(w http.ResponseWriter, r *http.Request) string {
	if s.cfg.Monitor == nil {
		http.Error(w, "monitoring is off", http.StatusNotFound)
		return ""
	}
	tok, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	name := s.cfg.Monitor.ProbeName(tok)
	if name == "" {
		http.Error(w, "unknown probe", http.StatusUnauthorized)
	}
	return name
}

func (s *Server) handleProbeTasks(w http.ResponseWriter, r *http.Request) {
	name := s.probeAuth(w, r)
	if name == "" {
		return
	}
	// the private networks the probe sits in (?local=10.1.0.0/16,…): a mirror probe repeats everything there
	var local []netip.Prefix
	for _, v := range strings.Split(r.URL.Query().Get("local"), ",") {
		if p, err := netip.ParsePrefix(strings.TrimSpace(v)); err == nil && p.Addr().IsPrivate() && len(local) < 16 {
			local = append(local, p.Masked())
		}
	}
	writeJSONResp(w, map[string]any{"probe": name, "checks": s.cfg.Monitor.ProbeTasks(name, local)})
}

func (s *Server) monitorGet(f func(*http.Request) any) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.cfg.Monitor == nil {
			http.Error(w, "monitoring is off", http.StatusNotFound)
			return
		}
		writeJSONResp(w, f(r))
	}
}

// monitorWrite guards changing requests: monitoring on + the X-Netmap header (CSRF).
func (s *Server) monitorWrite(w http.ResponseWriter, r *http.Request) bool {
	if s.cfg.Monitor == nil {
		http.Error(w, "monitoring is off", http.StatusNotFound)
		return false
	}
	if r.Header.Get("X-Netmap") != "1" {
		http.Error(w, "missing X-Netmap header", http.StatusBadRequest)
		return false
	}
	return true
}

func (s *Server) handleSettings(w http.ResponseWriter, r *http.Request) {
	if !s.monitorWrite(w, r) {
		return
	}
	var st monitor.Settings
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&st); err != nil {
		http.Error(w, "bad settings", http.StatusBadRequest)
		return
	}
	if err := s.cfg.Monitor.SetSettings(st); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSONResp(w, s.cfg.Monitor.Settings())
}

func (s *Server) handleMute(w http.ResponseWriter, r *http.Request) {
	if !s.monitorWrite(w, r) {
		return
	}
	var req struct {
		Check   string `json:"check"`
		Folder  string `json:"folder"` // instead of check: every check in this folder ("site" or "site›host")
		Minutes int    `json:"minutes"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil || (req.Check == "") == (req.Folder == "") || req.Minutes < 0 || req.Minutes > 525600 {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	mute := s.cfg.Monitor.Mute
	if req.Folder != "" {
		mute, req.Check = s.cfg.Monitor.MuteFolder, req.Folder
	}
	if err := mute(req.Check, time.Duration(req.Minutes)*time.Minute); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSONResp(w, s.cfg.Monitor.Settings())
}

// handleMarkExpected turns anomaly incidents into a known pattern ("this is expected").
func (s *Server) handleMarkExpected(w http.ResponseWriter, r *http.Request) {
	if !s.monitorWrite(w, r) {
		return
	}
	var req struct {
		Incidents []monitor.IncidentRef `json:"incidents"`
		Repeat    string                `json:"repeat"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil || len(req.Incidents) == 0 || len(req.Incidents) > 200 {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	p, err := s.cfg.Monitor.MarkExpected(req.Incidents, req.Repeat)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSONResp(w, p)
}

func (s *Server) handleDeletePattern(w http.ResponseWriter, r *http.Request) {
	if !s.monitorWrite(w, r) {
		return
	}
	if !s.cfg.Monitor.DeletePattern(r.PathValue("id")) {
		http.Error(w, "no such pattern", http.StatusNotFound)
		return
	}
	writeJSONResp(w, s.cfg.Monitor.Patterns())
}

func (s *Server) handleTestNotify(w http.ResponseWriter, r *http.Request) {
	if !s.monitorWrite(w, r) {
		return
	}
	if err := s.cfg.Monitor.TestNotify(r.Context()); err != nil {
		writeJSONResp(w, map[string]string{"error": err.Error()})
		return
	}
	writeJSONResp(w, map[string]bool{"ok": true})
}

func (s *Server) handleProbeRoutes(w http.ResponseWriter, r *http.Request) {
	name := s.probeAuth(w, r)
	if name == "" {
		return
	}
	var rs []checks.Route
	if err := json.NewDecoder(io.LimitReader(r.Body, 8<<20)).Decode(&rs); err != nil {
		http.Error(w, "bad routes", http.StatusBadRequest)
		return
	}
	writeJSONResp(w, map[string]int{"accepted": s.cfg.Monitor.ProbeRoutes(name, rs)})
}

func (s *Server) handleProbeResults(w http.ResponseWriter, r *http.Request) {
	name := s.probeAuth(w, r)
	if name == "" {
		return
	}
	var rs []checks.Result
	if err := json.NewDecoder(io.LimitReader(r.Body, 8<<20)).Decode(&rs); err != nil {
		http.Error(w, "bad results", http.StatusBadRequest)
		return
	}
	writeJSONResp(w, map[string]int{"accepted": s.cfg.Monitor.ProbeResults(name, rs)})
}

// ErrNoToken is returned by config loading when no NetBird token is configured.
var ErrNoToken = errors.New("no NetBird token: set NETMAP_NETBIRD_TOKEN or NETMAP_NETBIRD_TOKEN_FILE")

// ---------------------------------------------------------------- incident analyses

func (s *Server) analystOn(w http.ResponseWriter) bool {
	if s.cfg.Analyst == nil {
		http.Error(w, "incident analysis is off", http.StatusNotFound)
		return false
	}
	return true
}

func (s *Server) handleAnalystInfo(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Analyst == nil {
		writeJSONResp(w, map[string]any{"enabled": false})
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	jobs := s.cfg.Analyst.Jobs(limit)
	for i := range jobs {
		jobs[i].Raw = "" // the answer as the model wrote it stays on disk; the UI shows the restored one
	}
	writeJSONResp(w, map[string]any{"enabled": true, "backends": s.cfg.Analyst.Backends(r.Context()), "jobs": jobs})
}

func (s *Server) handleAnalyse(w http.ResponseWriter, r *http.Request) {
	if !s.monitorWrite(w, r) || !s.analystOn(w) {
		return
	}
	var req struct {
		Incident string `json:"incident"`
		Backend  string `json:"backend"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&req); err != nil || req.Incident == "" {
		http.Error(w, "need {incident, backend?}", http.StatusBadRequest)
		return
	}
	id, err := s.cfg.Analyst.Request(req.Incident, req.Backend)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSONResp(w, map[string]string{"job": id})
}

func (s *Server) handleAnalysisPrompt(w http.ResponseWriter, r *http.Request) {
	if !s.analystOn(w) {
		return
	}
	txt, err := s.cfg.Analyst.Prompt(r.PathValue("id"))
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	io.WriteString(w, txt)
}

func (s *Server) workerAuth(w http.ResponseWriter, r *http.Request) bool {
	if !s.analystOn(w) {
		return false
	}
	tok, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !s.cfg.Analyst.WorkerAuth(tok) {
		http.Error(w, "unknown worker", http.StatusUnauthorized)
		return false
	}
	return true
}

func (s *Server) handleAnalystNext(w http.ResponseWriter, r *http.Request) {
	if !s.workerAuth(w, r) {
		return
	}
	job, err := s.cfg.Analyst.NextRemote(r.Context())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if job == nil {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	writeJSONResp(w, job)
}

func (s *Server) handleAnalystResult(w http.ResponseWriter, r *http.Request) {
	if !s.workerAuth(w, r) {
		return
	}
	var res analyst.WorkerResult
	if err := json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&res); err != nil || res.ID == "" {
		http.Error(w, "bad result", http.StatusBadRequest)
		return
	}
	if err := s.cfg.Analyst.RemoteResult(res); err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
