// Package monitor derives checks from the map, runs the ones the server can reach, hands the
// rest to probes, stores every result in round-robin series and computes up/down states.
package monitor

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net/netip"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/yniverz/netmap/internal/checks"
	"github.com/yniverz/netmap/internal/model"
	"github.com/yniverz/netmap/internal/nbstatus"
	"github.com/yniverz/netmap/internal/overlay"
	"github.com/yniverz/netmap/internal/tsdb"
)

// Runner names.
const (
	Server = "server"
	Probe  = "probe" // any probe; results are stored per probe name
)

// States, worst last.
const (
	Unknown  = "unknown"
	Up       = "up"
	Degraded = "degraded"
	Down     = "down"
	Offline  = "offline" // a peer NetBird reports as disconnected (laptop away) – not an alarm
)

// Check is a spec plus where it belongs.
type Check struct {
	checks.Spec
	Name    string `json:"name"`
	Runner  string `json:"runner"`
	Node    string `json:"node,omitempty"`
	Service string `json:"service,omitempty"`
	Trace   bool   `json:"trace,omitempty"` // traceroute companion of a ping check
	// Underlay marks the traceroute of the internet path under a peer's NetBird tunnel (ID "under:peer:…").
	Underlay bool `json:"underlay,omitempty"`
	// Layer of a reverse-proxy service check: "front" (the proxy cluster's public path, one per cluster),
	// "backend" (the service's target, requested directly) or "service" (the domain end to end, slowly).
	Layer string `json:"layer,omitempty"`
	// PublicName: on a public-address check, the site's / server's DNS name (overlay public_name)
	PublicName string `json:"public_name,omitempty"`
	front      string // service layer: the front-door check of its cluster
	// onlyProbes: a probe check only these probes run (a backend in their own network netmap can't reach)
	onlyProbes []string
	// Group is where the target sits, derived from the map: [site, host] for map boxes, ["Web services",
	// parent domain] for reverse-proxy services, ["Internet"] for extra checks without a box.
	Group  []string `json:"group,omitempty"`
	peer   bool
	online bool
}

// Config for the monitor.
type Config struct {
	DataDir   string
	LocalNets []netip.Prefix    // reachable directly from the server
	Probes    map[string]string // probe name -> token
	Mirror    []string          // probes that also repeat the server's public / mesh checks (see mirror.go)
	Log       *slog.Logger
	Notifier  Notifier       // optional (Telegram)
	PublicURL string         // for links in notifications
	Location  *time.Location // local time for daily patterns (default: the process's)
}

type key struct{ check, runner string }

// Monitor owns checks, results and series.
type Monitor struct {
	cfg Config

	mu      sync.RWMutex
	checks  map[string]*Check
	last    map[key]checks.Result
	nextRun map[string]time.Time
	running map[string]bool
	series  map[key]*tsdb.Series
	probes  map[string]time.Time // last contact

	settings           *Settings
	alerts             map[key]*alertState
	events             []Event
	lastEventID        int64
	logOpen            map[openKey]bool // incidents the event log has open (trackOpen)
	eventsSinceCompact int
	stateDirty         bool
	routes             map[key][]RouteEntry
	notifier           Notifier
	pending            []Event
	notifyOK           time.Time
	notifyErr          string
	notifyErrAt        time.Time
	avail              map[key]*availCache
	anom               map[key]*anomState
	patterns           []*Pattern
	group              groupState
	links              map[string]nbstatus.Link // netmap's own NetBird connections, by mesh IP
	unchecked          []Unchecked
	linksAt            time.Time
	linksErr           string
	started            time.Time
	probeLost          map[string]bool           // probes reported as silent
	probeNets          map[string][]netip.Prefix // the private networks each probe sits in (it reports them)
	gateways           map[string]bool           // map node ids of routing peers (for event titles)
}

func New(cfg Config) *Monitor {
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	m := &Monitor{cfg: cfg, checks: map[string]*Check{}, last: map[key]checks.Result{}, nextRun: map[string]time.Time{},
		running: map[string]bool{}, series: map[key]*tsdb.Series{}, probes: map[string]time.Time{},
		alerts: map[key]*alertState{}, routes: map[key][]RouteEntry{}, notifier: cfg.Notifier, avail: map[key]*availCache{},
		anom: map[key]*anomState{}, started: time.Now()}
	m.loadSettings()
	m.loadPatterns()
	m.loadEvents()
	m.loadState()
	m.restoreAnomalies()
	return m
}

// HasProbes says whether any probe is configured.
func (m *Monitor) HasProbes() bool { return len(m.cfg.Probes) > 0 }

func (m *Monitor) runnerFor(addr string) string {
	a, err := netip.ParseAddr(addr)
	if err != nil {
		return Server // a hostname: resolve from the server (public)
	}
	for _, p := range m.cfg.LocalNets {
		if p.Contains(a) {
			return Server
		}
	}
	if !a.IsPrivate() && !netip.MustParsePrefix("100.64.0.0/10").Contains(a) && !a.IsLoopback() {
		return Server // public
	}
	if m.HasProbes() {
		return Probe
	}
	return ""
}

// Derive builds the check list from the model (and overlay extras).
func (m *Monitor) Derive(md *model.Model, ov *overlay.Overlay) {
	out := map[string]*Check{}
	add := func(c *Check) {
		if c.Runner == "" || c.Target == "" {
			return
		}
		if c.Interval <= 0 {
			c.Interval = 60
		}
		out[c.ID] = c
	}
	for _, n := range md.Nodes {
		if n.Status != "" || n.Missing || n.NoMonitor {
			continue // stopped guests, offline nodes, peers that don't exist
		}
		switch {
		case n.Kind == "peer" && n.IP != "":
			// the mesh is "local" when netmap itself is a NetBird peer (mesh range in NETMAP_LOCAL_NETS)
			add(&Check{Spec: checks.Spec{ID: "peer:" + n.ID, Kind: checks.Ping, Target: n.IP}, Name: n.Label + " (mesh)",
				Runner: m.runnerFor(n.IP), Node: n.ID, peer: true, online: n.Connected})
		case n.Endpoint != "":
			host, port := splitHostPort(n.Endpoint)
			if port > 0 {
				add(&Check{Spec: checks.Spec{ID: "tcp:" + n.ID, Kind: checks.TCP, Target: host, Port: port}, Name: n.Label,
					Runner: m.runnerFor(host), Node: n.ID})
			}
		case n.Address != "" && n.Kind != "subnet":
			add(&Check{Spec: checks.Spec{ID: "ping:" + n.ID, Kind: checks.Ping, Target: n.Address}, Name: n.Label,
				Runner: m.runnerFor(n.Address), Node: n.ID})
		}
	}
	unchecked := m.deriveServices(md, add)
	m.derivePublic(md, add, placer(md))
	if ov != nil {
		for _, c := range ov.Checks {
			r := c.Runner
			if r == "" {
				r = Server
			}
			if r == Probe && !m.HasProbes() {
				continue
			}
			add(&Check{Spec: checks.Spec{ID: "extra:" + slug(c.Name), Kind: c.Kind, Target: c.Target, Port: c.Port, Interval: c.Interval},
				Name: c.Name, Runner: r, Node: c.Box})
		}
	}
	place := placer(md)
	for _, c := range out {
		switch {
		case len(c.Group) > 0: // set where it was derived (service checks)
		case c.Layer == LayerBackend && c.Node != "":
			c.Group = place(c.Node) // where the backend runs
		case c.Node != "":
			c.Group = place(c.Node)
		}
		if len(c.Group) == 0 {
			c.Group = []string{"Internet"}
		}
	}
	m.mu.RLock()
	traceIv := m.settings.TraceInterval
	m.mu.RUnlock()
	for id, c := range out {
		if c.Kind == checks.Ping {
			t := &Check{Spec: checks.Spec{ID: "trace:" + id, Kind: checks.Trace, Target: c.Target, Interval: traceIv}, Name: c.Name,
				Runner: c.Runner, Node: c.Node, Trace: true, Group: c.Group}
			out[t.ID] = t
		}
	}
	m.mu.Lock()
	for _, c := range out {
		if c.peer {
			m.peerOnline(c, c.online)
		}
	}
	m.syncUnderlay(out)
	dropCoveredPorts(out)
	m.checks = out
	m.gateways = gatewayNodes(md)
	// the place of each logged event follows its check while the check exists (the first map after a restart can
	// still be incomplete); once a check is renamed or removed, its last known place stays
	for i := range m.events {
		if c := out[trimTrace(m.events[i].Check)]; c != nil && len(c.Group) > 0 {
			m.events[i].Group = c.Group
		}
	}
	m.unchecked = unchecked
	now := time.Now()
	for id := range out {
		if _, ok := m.nextRun[id]; !ok {
			m.nextRun[id] = now.Add(time.Duration(rand.IntN(30)) * time.Second) // spread the first round
		}
	}
	m.mu.Unlock()
}

func splitHostPort(s string) (string, int) {
	i := strings.LastIndex(s, ":")
	if i < 0 {
		return s, 0
	}
	var p int
	fmt.Sscanf(s[i+1:], "%d", &p)
	return s[:i], p
}

func slug(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '.' || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteRune('-')
		}
	}
	return b.String()
}

// Run executes the server's checks until ctx ends.
func (m *Monitor) Run(ctx context.Context) {
	go m.runNotifier(ctx)
	go m.anomalyLoop(ctx.Done())
	go func() {
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				m.saveState()
				return
			case <-t.C:
				m.mu.Lock()
				dirty := m.stateDirty
				m.stateDirty = false
				m.mu.Unlock()
				if dirty {
					m.saveState()
				}
			}
		}
	}()
	sem := make(chan struct{}, 16)
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		now := time.Now()
		m.mu.Lock()
		m.watchProbes(now)
		var due []*Check
		for id, c := range m.checks {
			if c.Runner == Server && !m.running[id] && !now.Before(m.nextRun[id]) {
				m.running[id] = true
				m.nextRun[id] = now.Add(time.Duration(c.Interval) * time.Second)
				due = append(due, c)
			}
		}
		m.mu.Unlock()
		for _, c := range due {
			sem <- struct{}{}
			go func(c *Check) {
				defer func() { <-sem }()
				cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
				if c.Kind == checks.Trace {
					rt := checks.RunTrace(cctx, c.Spec)
					rt.Runner = Server
					m.recordRoute(c, rt)
				} else {
					r := checks.Run(cctx, c.Spec)
					r.Runner = Server
					m.record(r)
					if c.Layer == LayerService && r.Received == 0 {
						m.mu.Lock() // a slower check that fails: look again in a minute
						m.nextRun[c.ID] = time.Now().Add(time.Minute)
						m.mu.Unlock()
					}
				}
				cancel()
				m.mu.Lock()
				delete(m.running, c.ID)
				m.mu.Unlock()
			}(c)
		}
	}
}

func (m *Monitor) seriesFor(k key) *tsdb.Series {
	if s := m.series[k]; s != nil {
		return s
	}
	h := sha256.Sum256([]byte(k.check + "\x00" + k.runner))
	s, err := tsdb.Open(filepath.Join(m.cfg.DataDir, "series", hex.EncodeToString(h[:12])+".ts"))
	if err != nil {
		m.cfg.Log.Warn("series not opened", "check", k.check, "err", err)
		return nil
	}
	m.series[k] = s
	return s
}

func (m *Monitor) record(r checks.Result) {
	k := key{r.Check, r.Runner}
	m.mu.Lock()
	m.last[k] = r
	s := m.seriesFor(k)
	c := m.checks[r.Check]
	m.mu.Unlock()
	if s != nil {
		if err := s.Add(tsdb.Sample{Time: r.Time, OK: r.Received > 0, Min: r.Min, Med: r.Med, Max: r.Max, Loss: r.Loss}); err != nil {
			m.cfg.Log.Warn("series write failed", "check", r.Check, "err", err)
		}
	}
	if c != nil {
		m.mu.Lock()
		m.evaluate(c, r)
		m.mu.Unlock()
	}
}

// ---------------------------------------------------------------------------
// probes

// ProbeName returns the probe a bearer token belongs to.
func (m *Monitor) ProbeName(token string) string {
	for name, t := range m.cfg.Probes {
		if token != "" && subtle.ConstantTimeCompare([]byte(token), []byte(t)) == 1 {
			return name
		}
	}
	return ""
}

// ProbeTasks lists what a probe should measure.
// ProbeTasks lists a probe's checks. local: the private networks it sits in itself (a mirror probe repeats
// everything there, see mirror.go).
func (m *Monitor) ProbeTasks(probe string, local []netip.Prefix) []checks.Spec {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.probes[probe] = time.Now()
	if m.probeNets == nil {
		m.probeNets = map[string][]netip.Prefix{}
	}
	m.probeNets[probe] = local
	var out []checks.Spec
	now := time.Now()
	mirror := m.isMirror(probe)
	for _, c := range m.checks {
		switch {
		case c.Runner == Probe:
			if len(c.onlyProbes) == 0 || slices.Contains(c.onlyProbes, probe) {
				out = append(out, c.Spec)
			}
		case mirror && mirrorable(c, local):
			s := c.Spec
			s.Slot = m.slotFor(c, now)
			out = append(out, s)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// ProbeRoutes stores a probe's traceroutes.
func (m *Monitor) ProbeRoutes(probe string, rs []checks.Route) int {
	n := 0
	for _, r := range rs {
		m.mu.RLock()
		c := m.checks[r.Check]
		m.mu.RUnlock()
		if c == nil || !c.Trace || !m.acceptsFrom(c, probe) {
			continue
		}
		r.Runner = probe
		if r.Time.After(time.Now()) || r.Time.Before(time.Now().Add(-time.Hour)) {
			r.Time = time.Now().UTC()
		}
		m.recordRoute(c, r)
		n++
	}
	return n
}

// ProbeResults stores a probe's results (only for probe checks; times are clamped).
func (m *Monitor) ProbeResults(probe string, rs []checks.Result) int {
	now := time.Now()
	m.mu.Lock()
	m.probes[probe] = now
	valid := make([]checks.Result, 0, len(rs))
	for _, r := range rs {
		c := m.checks[r.Check]
		if !m.acceptsFrom(c, probe) || c.Trace {
			continue
		}
		if r.Time.After(now) || r.Time.Before(now.Add(-time.Hour)) {
			r.Time = now
		}
		r.Runner = probe
		valid = append(valid, r)
	}
	m.mu.Unlock()
	for _, r := range valid {
		m.record(r)
	}
	return len(valid)
}

// ---------------------------------------------------------------------------
// status

// CheckStatus is what the UI shows per check and runner.
type CheckStatus struct {
	Check
	By         string         `json:"by"`               // "server" or the probe's name
	Mirror     bool           `json:"mirror,omitempty"` // a mirror probe's copy of a server check
	State      string         `json:"state"`
	Last       *checks.Result `json:"last,omitempty"`
	Alerts     []string       `json:"alerts,omitempty"`
	Since      time.Time      `json:"since,omitzero"` // down since
	Baseline   float64        `json:"baseline,omitempty"`
	RouteHops  int            `json:"route_hops,omitempty"`
	RouteMoved time.Time      `json:"route_changed,omitzero"`
	Link       *nbstatus.Link `json:"link,omitempty"` // peers: how netmap's NetBird client reaches it
	Muted      time.Time      `json:"muted_until,omitzero"`
	Reason     string         `json:"reason,omitempty"` // the state in words
}

// Status is the whole picture.
type Status struct {
	Checks   []CheckStatus        `json:"checks"`
	Nodes    map[string]string    `json:"nodes"`
	Services map[string]string    `json:"services"`
	Probes   map[string]time.Time `json:"probes"`
	// service targets netmap can't check directly (they're covered by the end-to-end check)
	Unchecked []Unchecked `json:"unchecked,omitempty"`
}

var rank = map[string]int{Unknown: 0, Offline: 1, Up: 2, Degraded: 3, Down: 4}

// state uses the alert engine: "down" only once confirmed (down_after), a single failure or an
// active latency/loss/certificate alert is "degraded".
func state(c *Check, r *checks.Result, a *alertState, now time.Time) string {
	if c.peer && !c.online {
		return Offline
	}
	if r == nil || now.Sub(r.Time) > time.Duration(3*c.Interval+30)*time.Second {
		return Unknown
	}
	if (c.Layer == LayerBackend || c.Layer == LayerPublic) && (a == nil || !a.Answered) {
		return Unknown // never answered netmap: not reachable from here, not "down"
	}
	if a != nil && a.Down {
		return Down
	}
	// one lost echo in a burst is normal noise (it shows in the chart); degraded means a rule fired or
	// the last check got no answer at all (but not often enough yet for "down")
	if r.Received == 0 || (a != nil && (a.LatHigh || a.LossHigh || a.CertWarned)) {
		return Degraded
	}
	return Up
}

// reason explains the state in words (shown next to it in the monitoring view).
func reason(c *Check, by string, r *checks.Result, a *alertState, s *Settings, now time.Time) string {
	if c.peer && !c.online {
		return "NetBird reports this peer offline – not checked as an outage"
	}
	if r == nil {
		return "not measured yet"
	}
	if (c.Layer == LayerBackend || c.Layer == LayerPublic) && (a == nil || !a.Answered) && r.Received == 0 {
		return "has never answered netmap (" + r.Error + ") – probably closed to it on purpose (a firewall on the host or on the way); no alerts until it answers once"
	}
	if age := now.Sub(r.Time); age > time.Duration(3*c.Interval+30)*time.Second {
		return "no result for " + fmtDur(age)
	}
	var why []string
	if a != nil && a.Down {
		msg := "no answer"
		if r.Error != "" {
			msg += " (" + r.Error + ")"
		}
		if !a.DownSince.IsZero() {
			msg += " for " + fmtDur(now.Sub(a.DownSince))
		}
		why = append(why, msg)
	} else if r.Received == 0 {
		fails := 1
		if a != nil && a.Fails > 0 {
			fails = a.Fails
		}
		e := r.Error
		if e == "" {
			e = "no answer"
		}
		why = append(why, fmt.Sprintf("last check failed (%s) – %d of %d failures before down", e, fails, downAfter(c, s)))
	}
	if a != nil && a.LatHigh {
		why = append(why, fmt.Sprintf("latency %s, normal %s (alert above ×%.1f and +%s)", fmtMs(median(a.recent[max(0, len(a.recent)-3):])), fmtMs(a.baseline), s.LatencyFactor, fmtMs(latMargin(c, s, by))))
	}
	if a != nil && a.LossHigh {
		var sum float64
		for _, l := range a.recentLoss {
			sum += l
		}
		why = append(why, fmt.Sprintf("packet loss %.0f%% over the last %d checks (alert from %.0f%%)", sum/float64(max(1, len(a.recentLoss)))*100, len(a.recentLoss), s.LossPercent))
	}
	if a != nil && a.CertWarned && !r.CertExpiry.IsZero() {
		why = append(why, "certificate expires "+r.CertExpiry.Format("2006-01-02"))
	}
	if len(why) == 0 {
		msg := "all fine"
		if r.Sent > 1 && r.Received < r.Sent {
			msg += fmt.Sprintf(" – %d of %d echoes lost in the last check (normal noise unless it keeps up)", r.Sent-r.Received, r.Sent)
		}
		return msg
	}
	return strings.Join(why, "; ")
}

func latMargin(c *Check, s *Settings, by string) float64 {
	if v := s.effective(c.ID, c.Group, by).LatencyMinMs; v > 0 {
		return v
	}
	if c.Kind == checks.HTTP {
		return s.LatencyMinMsHTTP
	}
	return s.LatencyMinMs
}

func alertList(c *Check, a *alertState, now time.Time) []string {
	if a == nil || (c.peer && !c.online) {
		return nil
	}
	var out []string
	if a.Down {
		out = append(out, EvDown)
	} else if a.Fails > 0 {
		out = append(out, "failing")
	}
	if a.LatHigh {
		out = append(out, EvLatency)
	}
	if a.LossHigh {
		out = append(out, EvLoss)
	}
	if a.CertWarned {
		out = append(out, EvCert)
	}
	return out
}

func (m *Monitor) Status() Status {
	m.mu.RLock()
	defer m.mu.RUnlock()
	now := time.Now()
	st := Status{Nodes: map[string]string{}, Services: map[string]string{}, Probes: map[string]time.Time{}, Unchecked: m.unchecked}
	for p, t := range m.probes {
		st.Probes[p] = t
	}
	worse := func(mp map[string]string, id, s string) {
		if id == "" {
			return
		}
		if cur, ok := mp[id]; !ok || rank[s] > rank[cur] {
			mp[id] = s
		}
	}
	for _, c := range m.checks {
		if c.Trace {
			continue
		}
		for _, by := range m.runnersOf(c) {
			cs := CheckStatus{Check: *c, By: by, Mirror: c.Runner == Server && by != Server}
			if r, ok := m.last[key{c.ID, by}]; ok {
				rr := r
				cs.Last = &rr
			}
			a := m.alerts[key{c.ID, by}]
			cs.State = state(c, cs.Last, a, now)
			cs.Reason = reason(c, by, cs.Last, a, m.settings, now)
			cs.Alerts = alertList(c, a, now)
			if st := m.anom[key{c.ID, by}]; st != nil && !(c.peer && !c.online) {
				for _, sig := range []string{SigShift, SigJitter} {
					if st.get(sig).open {
						cs.Alerts = append(cs.Alerts, sigEvent(sig, true)) // "shift" / "jitter"
					}
				}
			}
			if a != nil {
				if a.Down {
					cs.Since = a.DownSince
				}
				cs.Baseline = a.baseline
			}
			if t := m.alerts[key{"trace:" + c.ID, by}]; t != nil {
				if t.route != nil {
					cs.RouteHops = len(t.route.Hops)
				}
				cs.RouteMoved = t.RouteChange
			}
			if c.peer {
				if l, ok := m.links[c.Target]; ok {
					cs.Link = &l
				}
			}
			if mu := m.settings.effective(c.ID, c.Group, by).MuteUntil; now.Before(mu) {
				cs.Muted = mu
			}
			st.Checks = append(st.Checks, cs)
			if !cs.Mirror { // the map shows the check's own runner (netmap); mirrors are in the monitoring view
				worse(st.Nodes, c.Node, cs.State)
				worse(st.Services, c.Service, cs.State)
			}
		}
	}
	sort.Slice(st.Checks, func(i, j int) bool {
		a, b := st.Checks[i], st.Checks[j]
		if rank[a.State] != rank[b.State] {
			return rank[a.State] > rank[b.State]
		}
		return a.Name < b.Name
	})
	return st
}

// Series returns the stored points of one check as measured by one runner.
func (m *Monitor) Series(check, by string, from, to time.Time) ([]tsdb.Point, time.Duration, error) {
	m.mu.Lock()
	if _, ok := m.checks[check]; !ok {
		m.mu.Unlock()
		return nil, 0, fmt.Errorf("unknown check")
	}
	if _, isProbe := m.cfg.Probes[by]; by != Server && !isProbe {
		m.mu.Unlock()
		return nil, 0, fmt.Errorf("unknown runner")
	}
	s := m.seriesFor(key{check, by})
	m.mu.Unlock()
	if s == nil {
		return nil, 0, fmt.Errorf("no series")
	}
	return s.Read(from, to)
}

// placer returns a function giving the map location of a node: the outermost labelled box (usually a
// site) and the innermost host box inside it (or the innermost labelled box at all).
func placer(md *model.Model) func(id string) []string {
	conts := map[string]*model.Container{}
	for i := range md.Containers {
		conts[md.Containers[i].ID] = &md.Containers[i]
	}
	nodes := map[string]*model.Node{}
	for _, n := range md.Nodes {
		nodes[n.ID] = n
	}
	label := func(c *model.Container) string { return c.Label }
	return func(id string) []string {
		var chain []*model.Container // innermost first
		in := ""
		if n := nodes[id]; n != nil {
			in = n.In
		} else if c := conts[id]; c != nil {
			if c.Label != "" {
				chain = append(chain, c)
			}
			in = c.In
		}
		for seen := 0; in != "" && seen < 64; seen++ {
			if c := conts[in]; c != nil {
				if c.Label != "" { // unlabelled boxes only arrange things
					chain = append(chain, c)
				}
				in = c.In
			} else if n := nodes[in]; n != nil {
				in = n.In
			} else {
				break
			}
		}
		if len(chain) == 0 {
			return nil
		}
		top := chain[len(chain)-1]
		out := []string{label(top)}
		inner := chain[:len(chain)-1]
		for _, c := range inner {
			if c.Kind == "host" {
				return append(out, label(c))
			}
		}
		if len(inner) > 0 {
			out = append(out, label(inner[0]))
		}
		return out
	}
}

// parentDomain: "ai.example.com" -> "example.com", "example.com" stays.
func parentDomain(d string) string {
	parts := strings.Split(strings.TrimSuffix(d, "."), ".")
	if len(parts) <= 2 {
		return d
	}
	return strings.Join(parts[1:], ".")
}
