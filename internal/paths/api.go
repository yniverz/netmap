package paths

import (
	"encoding/json"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/yniverz/netmap/internal/checks"
	"github.com/yniverz/netmap/internal/tsdb"
)

// ---- probe protocol (on the main port and the peer port) ----

func (b *Core) probeAuth(w http.ResponseWriter, r *http.Request) string {
	tok, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	name := b.ProbeName(strings.TrimSpace(tok))
	if name == "" {
		http.Error(w, "unknown probe token", http.StatusUnauthorized)
	}
	return name
}

// ProbeRoutes registers the probe protocol on a mux.
func (b *Core) ProbeRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/probe/tasks", func(w http.ResponseWriter, r *http.Request) {
		name := b.probeAuth(w, r)
		if name == "" {
			return
		}
		var h Hello
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&h); err != nil {
			http.Error(w, "bad hello", http.StatusBadRequest)
			return
		}
		writeJSON(w, b.Tasks(name, h))
	})
	mux.HandleFunc("POST /api/probe/results", func(w http.ResponseWriter, r *http.Request) {
		name := b.probeAuth(w, r)
		if name == "" {
			return
		}
		var rs []checks.Result
		if err := json.NewDecoder(io.LimitReader(r.Body, 16<<20)).Decode(&rs); err != nil {
			http.Error(w, "bad results", http.StatusBadRequest)
			return
		}
		writeJSON(w, map[string]int{"accepted": b.Results(name, rs)})
	})
	mux.HandleFunc("POST /api/probe/routes", func(w http.ResponseWriter, r *http.Request) {
		name := b.probeAuth(w, r)
		if name == "" {
			return
		}
		var rs []checks.Route
		if err := json.NewDecoder(io.LimitReader(r.Body, 16<<20)).Decode(&rs); err != nil {
			http.Error(w, "bad routes", http.StatusBadRequest)
			return
		}
		writeJSON(w, map[string]int{"accepted": b.Routes(name, rs)})
	})
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	json.NewEncoder(w).Encode(v)
}

// ---- UI ----

// UIRoutes registers the read API and the settings writes (write checks the CSRF header).
func (b *Core) UIRoutes(mux *http.ServeMux, write func(http.ResponseWriter, *http.Request) bool) {
	mux.HandleFunc("GET /api/v1/state", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, b.State(time.Now())) })
	mux.HandleFunc("GET /api/v1/checks", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, b.Checks()) })
	mux.HandleFunc("GET /api/v1/check", func(w http.ResponseWriter, r *http.Request) {
		c, ok := b.Check(r.URL.Query().Get("key"))
		if !ok {
			http.Error(w, "no such check", http.StatusNotFound)
			return
		}
		c.Avail = b.Availability(c.Key, time.Now())
		writeJSON(w, c)
	})
	mux.HandleFunc("GET /api/v1/summary", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, b.Summaries(time.Now())) })
	mux.HandleFunc("GET /api/v1/site-quality", func(w http.ResponseWriter, r *http.Request) {
		d, ok := ranges[r.URL.Query().Get("range")]
		if !ok {
			d = 24 * time.Hour
		}
		scope := r.URL.Query().Get("scope")
		switch scope {
		case ScopeOut, ScopeIn, ScopeInside:
		default:
			scope = ScopeAll
		}
		writeJSON(w, b.SiteQuality(r.URL.Query().Get("site"), scope, d, time.Now()))
	})
	mux.HandleFunc("GET /api/v1/series", func(w http.ResponseWriter, r *http.Request) {
		d, ok := ranges[r.URL.Query().Get("range")]
		if !ok {
			d = 24 * time.Hour
		}
		now := time.Now()
		pts, step, err := b.Series(r.URL.Query().Get("key"), now.Add(-d), now)
		if err != nil {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		writeJSON(w, map[string]any{"step": int(step.Seconds()), "points": pts})
	})
	mux.HandleFunc("GET /api/v1/problem-view", func(w http.ResponseWriter, r *http.Request) {
		id, _ := strconv.ParseInt(r.URL.Query().Get("id"), 10, 64)
		v, ok := b.ProblemView(id, time.Now())
		if !ok {
			http.Error(w, "no such problem", http.StatusNotFound)
			return
		}
		writeJSON(w, v)
	})
	mux.HandleFunc("GET /api/v1/problems", func(w http.ResponseWriter, r *http.Request) {
		days, _ := strconv.Atoi(r.URL.Query().Get("days"))
		writeJSON(w, b.History(max(days, 1)))
	})
	mux.HandleFunc("GET /api/v1/routes", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, b.RouteViews()) })
	mux.HandleFunc("GET /api/v1/geo", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, b.Geo()) })
	mux.HandleFunc("GET /api/v1/topology", func(w http.ResponseWriter, r *http.Request) {
		b.mu.RLock()
		defer b.mu.RUnlock()
		writeJSON(w, b.topo)
	})
	mux.HandleFunc("GET /api/v1/rules", func(w http.ResponseWriter, r *http.Request) {
		b.mu.RLock()
		defer b.mu.RUnlock()
		writeJSON(w, b.rules)
	})
	mux.HandleFunc("PUT /api/v1/rules/{target}", func(w http.ResponseWriter, r *http.Request) {
		if !write(w, r) {
			return
		}
		var rule Rule
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&rule); err != nil {
			http.Error(w, "bad rule", http.StatusBadRequest)
			return
		}
		b.SetRule(r.PathValue("target"), rule)
		writeJSON(w, map[string]bool{"ok": true})
	})
	// retire a machine or service whose outage is clear (see retire.go); DELETE ends a retirement by hand
	mux.HandleFunc("POST /api/v1/problems/{id}/retire", func(w http.ResponseWriter, r *http.Request) {
		if !write(w, r) {
			return
		}
		id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
		if err := b.Retire(r.Context(), id, time.Now()); err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		writeJSON(w, map[string]bool{"ok": true})
	})
	mux.HandleFunc("DELETE /api/v1/retired/{component}", func(w http.ResponseWriter, r *http.Request) {
		if !write(w, r) {
			return
		}
		b.mu.Lock()
		b.unretire(map[string]bool{r.PathValue("component"): true}, time.Now())
		b.mu.Unlock()
		writeJSON(w, map[string]bool{"ok": true})
	})
	mux.HandleFunc("POST /api/v1/test-notify", func(w http.ResponseWriter, r *http.Request) {
		if !write(w, r) {
			return
		}
		if err := b.TestNotify(r.Context()); err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		writeJSON(w, map[string]bool{"ok": true})
	})
}

var ranges = map[string]time.Duration{"1h": time.Hour, "3h": 3 * time.Hour, "1d": 24 * time.Hour, "7d": 7 * 24 * time.Hour,
	"30d": 30 * 24 * time.Hour, "180d": 180 * 24 * time.Hour, "1y": 365 * 24 * time.Hour, "5y": 5 * 365 * 24 * time.Hour}

// SetRule sets (or, when empty, removes) the rule of a component or check.
func (b *Core) SetRule(target string, r Rule) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if r == (Rule{}) {
		delete(b.rules, target)
	} else {
		b.rules[target] = r
	}
	b.dirty = true
	b.sumMu.Lock()
	b.qcache = nil // site quality depends on the sites' no_quality rules
	b.sumMu.Unlock()
}

// Cell is one site-to-site entry of the matrix.
type Cell struct {
	State  string           `json:"state"`
	Layers map[string]Layer `json:"layers"`
}

// Layer summarises the paths of one kind between two sites.
type Layer struct {
	State string `json:"state"` // from problems (see shownState)
	// Live: the worst measured state when it differs (e.g. degraded right now, but no problem)
	Live string  `json:"live,omitempty"`
	Med  float64 `json:"med,omitempty"`
	Loss float64 `json:"loss,omitempty"`
	N    int     `json:"n"`
}

// SiteView is a site with its probes and host counts.
type SiteView struct {
	*Site
	Probes   []string `json:"probes"`
	HostsUp  int      `json:"hosts_up"`
	HostsAll int      `json:"hosts_all"`
	Off      int      `json:"off"`
	Services int      `json:"services"`
}

// ProbeView is a probe's status.
type ProbeView struct {
	Probe
	LastSeen time.Time `json:"last_seen,omitzero"`
	Silent   bool      `json:"silent"`
	Tasks    int       `json:"tasks"`
}

// StateView is the start page.
type StateView struct {
	Now        time.Time                  `json:"now"`
	Version    string                     `json:"version"`
	Sites      []SiteView                 `json:"sites"`
	Probes     []ProbeView                `json:"probes"`
	Matrix     map[string]map[string]Cell `json:"matrix"`
	Internet   map[string]Layer           `json:"internet"` // per site: its anchors
	Problems   []*Problem                 `json:"problems"`
	Retired    []RetiredView              `json:"retired,omitempty"` // machines and services taken out of service
	Components map[string]string          `json:"components"`        // component -> worst problem kind of open problems ("" = fine)
	// Pending: components only pending problems blame so far (shown muted: not yet a problem)
	Pending  map[string]string `json:"pending,omitempty"`
	Hosts    map[string]string `json:"hosts"`    // host id -> state seen from inside its site; hosts without checks are missing
	Services map[string]string `json:"services"` // domain -> state end to end (worst over probes)
	Entry    []string          `json:"entry"`
	Health   []string          `json:"health,omitempty"`
}

// stateRank for combining several paths: down beats degraded beats ok; unknown/unproven only when nothing else
var stateRank = map[string]int{Unknown: 0, Unproven: 0, OK: 1, Pending: 2, Degraded: 3, Down: 4}

// shownState: how a path counts on the map and in the matrix – degraded or down only while an open problem blames
// a component on it; "pending" while only a pending problem does; otherwise ok (the measurements may look off, but
// it isn't a problem)
func shownState(state string, path []string, open, pending map[string]string) string {
	if state != Degraded && state != Down {
		return state
	}
	for _, c := range path {
		if open[c] != "" {
			return state
		}
	}
	for _, c := range path {
		if pending[c] != "" {
			return Pending
		}
	}
	return OK
}

func worse(a, b string) string {
	if a == "" {
		return b
	}
	if stateRank[b] > stateRank[a] {
		return b
	}
	return a
}

// State builds the start page.
func (b *Core) State(now time.Time) StateView {
	health := b.Health(now)
	b.mu.RLock()
	defer b.mu.RUnlock()
	v := StateView{Now: now, Version: b.cfg.Version, Matrix: map[string]map[string]Cell{}, Internet: map[string]Layer{},
		Problems: []*Problem{}, Probes: []ProbeView{}, Sites: []SiteView{}, Entry: []string{},
		Components: map[string]string{}, Hosts: map[string]string{}, Services: map[string]string{}, Health: health}
	if b.topo == nil {
		return v
	}
	if b.topo.Entry != nil {
		v.Entry = b.topo.Entry
	}
	// probes
	for _, p := range b.probes {
		if p.LastSeen.IsZero() && !p.Core {
			v.Probes = append(v.Probes, ProbeView{Probe: p.Probe, Silent: true})
			continue
		}
		pv := ProbeView{Probe: p.Probe, LastSeen: p.LastSeen, Tasks: len(b.byProbe[p.Name])}
		pv.Silent = !p.Core && now.Sub(p.LastSeen) > 3*time.Minute
		if p.Core {
			pv.LastSeen = now
		}
		v.Probes = append(v.Probes, pv)
	}
	sort.Slice(v.Probes, func(i, j int) bool { return v.Probes[i].Name < v.Probes[j].Name })
	v.Retired = b.retiredList()
	// components blamed by open / pending problems (the matrix and the map colour paths by them)
	for _, p := range b.problems {
		for _, c := range p.Components {
			if p.State != Open {
				continue
			}
			if p.Kind == PDown || v.Components[c] == "" {
				v.Components[c] = p.Kind
			}
		}
	}
	for _, p := range b.visible() {
		for _, c := range p.Components {
			if p.State == Open || v.Components[c] != "" {
				continue
			}
			if v.Pending == nil {
				v.Pending = map[string]string{}
			}
			if p.Kind == PDown || v.Pending[c] == "" {
				v.Pending[c] = p.Kind
			}
		}
	}
	// matrix + internet + host and service states
	type acc struct {
		live      string
		state     string
		meds      []float64
		loss      float64
		n         int
		hasAnswer bool
	}
	cells := map[[3]string]*acc{}
	hostAcc := map[string]string{}
	for key, tk := range b.tasks {
		vd, ok := b.verdicts[key]
		if tk.Trace {
			continue
		}
		if !ok {
			if _, seen := hostAcc[tk.Subject]; tk.Kind == KLocal && !seen {
				hostAcc[tk.Subject] = Unknown // checked, no result yet
			}
			continue
		}
		layer := ""
		switch tk.Kind {
		case KPublic:
			layer = "public"
		case KMesh:
			layer = "mesh"
		case KGateway:
			layer = "gateway"
		case KRouted:
			layer = "routed"
		case KAnchor:
			layer = "internet"
		case KLocal:
			// A host with checks but no result yet is "unknown"; a host without any check stays out of the map,
			// so the UI can say "not checked".
			cur, seen := hostAcc[tk.Subject]
			if vd.State == Unknown {
				if !seen {
					hostAcc[tk.Subject] = Unknown
				}
			} else {
				if cur == Unknown {
					cur = ""
				}
				hostAcc[tk.Subject] = mergeInside(cur, vd.State)
			}
		case KService:
			if vd.State != Unknown {
				v.Services[tk.Subject] = worse(v.Services[tk.Subject], vd.State)
			}
		}
		if layer == "" {
			continue
		}
		to := tk.To
		if layer == "internet" {
			to = "internet"
		}
		k := [3]string{tk.From, to, layer}
		a := cells[k]
		if a == nil {
			a = &acc{}
			cells[k] = a
		}
		a.live = worse(a.live, vd.State)
		a.state = worse(a.state, shownState(vd.State, tk.Path, v.Components, v.Pending))
		a.n++
		if vd.Med > 0 {
			a.meds = append(a.meds, vd.Med)
		}
		a.loss = max(a.loss, vd.LossPct)
	}
	for k, a := range cells {
		sort.Float64s(a.meds)
		l := Layer{State: a.state, Loss: a.loss, N: a.n}
		if a.live != a.state {
			l.Live = a.live
		}
		if len(a.meds) > 0 {
			l.Med = a.meds[len(a.meds)/2]
		}
		if k[1] == "internet" {
			v.Internet[k[0]] = l
			continue
		}
		if v.Matrix[k[0]] == nil {
			v.Matrix[k[0]] = map[string]Cell{}
		}
		c := v.Matrix[k[0]][k[1]]
		if c.Layers == nil {
			c.Layers = map[string]Layer{}
		}
		c.Layers[k[2]] = l
		c.State = worse(c.State, l.State)
		v.Matrix[k[0]][k[1]] = c
	}
	v.Hosts = hostAcc
	// problems and the components they blame
	v.Problems = append(v.Problems, b.visible()...)
	for _, p := range b.recent {
		if now.Sub(p.Closed) < 24*time.Hour {
			v.Problems = append(v.Problems, p)
		}
	}
	sort.Slice(v.Problems, func(i, j int) bool { return v.Problems[i].FirstSeen.After(v.Problems[j].FirstSeen) })
	// sites
	for _, s := range b.topo.Sites {
		sv := SiteView{Site: s}
		for _, p := range b.probes {
			if p.Site == s.ID {
				sv.Probes = append(sv.Probes, p.Name)
			}
		}
		sort.Strings(sv.Probes)
		for _, h := range b.topo.Hosts {
			if h.Site != s.ID || h.Role == RoleClient || h.Role == RoleIgnore {
				continue
			}
			if h.Off {
				sv.Off++
				continue
			}
			if st, ok := hostAcc[h.ID]; ok && st != Unknown {
				sv.HostsAll++
				if st == OK || st == Degraded {
					sv.HostsUp++
				}
			}
		}
		for _, svc := range b.topo.Services {
			if svc.Backend != nil && b.topo.Hosts[svc.Backend.Host] != nil && b.topo.Hosts[svc.Backend.Host].Site == s.ID {
				sv.Services++
			}
		}
		v.Sites = append(v.Sites, sv)
	}
	return v
}

// mergeInside: a host is up when any probe of its site gets an answer.
func mergeInside(cur, st string) string {
	if cur == OK || st == OK {
		return OK
	}
	return worse(cur, st)
}

// CheckView is one task with its verdict.
type CheckView struct {
	*Task
	CheckKind string  `json:"check_kind"` // ping | tcp | http | … (Task.Kind says what the check is for)
	Key       string  `json:"key"`
	Verdict   Verdict `json:"verdict"`
}

// Checks lists every task with its verdict.
func (b *Core) Checks() []CheckView {
	b.mu.RLock()
	defer b.mu.RUnlock()
	out := make([]CheckView, 0, len(b.tasks))
	for k, tk := range b.tasks {
		if tk.Trace {
			continue
		}
		out = append(out, CheckView{Task: tk, CheckKind: tk.Spec.Kind, Key: k, Verdict: b.verdicts[k]})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out
}

// CheckDetail is one path in full.
type CheckDetail struct {
	CheckView
	Labels map[string]string  `json:"labels"`
	States map[string]string  `json:"states"` // component -> problem kind blaming it
	Recent []obs              `json:"recent"`
	Routes []RouteEntry       `json:"routes,omitempty"`
	Cert   time.Time          `json:"cert,omitzero"`
	Avail  map[string]float64 `json:"avail,omitempty"` // "1d"/"7d"/"30d" -> share answered, -1 = no data
}

// Check returns one path in detail.
func (b *Core) Check(key string) (CheckDetail, bool) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	tk := b.tasks[key]
	if tk == nil {
		return CheckDetail{}, false
	}
	l := Labeler{T: b.topo}
	d := CheckDetail{CheckView: CheckView{Task: tk, CheckKind: tk.Spec.Kind, Key: key, Verdict: b.verdicts[key]}, Labels: map[string]string{}, States: map[string]string{}}
	for _, c := range tk.Path {
		d.Labels[c] = l.Label(c)
	}
	for _, p := range b.visible() {
		for _, c := range p.Components {
			if _, on := d.Labels[c]; on {
				d.States[c] = p.Kind
			}
		}
	}
	if h := b.hist[key]; h != nil {
		d.Recent, d.Cert = append([]obs(nil), h.Ring...), h.Cert
	}
	tr := strings.Replace(key, tk.ID, "tr:"+tk.ID, 1)
	d.Routes = append([]RouteEntry(nil), b.routes[tr]...)
	return d, true
}

// Series reads a path's stored history.
func (b *Core) Series(key string, from, to time.Time) (any, time.Duration, error) {
	b.mu.Lock()
	if b.tasks[key] == nil && b.hist[key] == nil {
		b.mu.Unlock()
		return nil, 0, errNoCheck
	}
	s := b.seriesFor(key)
	b.mu.Unlock()
	if s == nil {
		return nil, 0, errNoCheck
	}
	return s.Read(from, to)
}

// ProblemPath is one failing path of a problem with its history around the problem's time.
type ProblemPath struct {
	Key    string       `json:"key"`
	Name   string       `json:"name"`
	Probe  string       `json:"probe"`
	Kind   string       `json:"kind"`             // check kind: ping, tcp, http, …
	Base   float64      `json:"base,omitempty"`   // its normal level (ms) when it joined the problem, else now
	State  string       `json:"state"`            // its verdict now
	Med    float64      `json:"med,omitempty"`    // its median now
	Points []tsdb.Point `json:"points,omitempty"` // from From to To
	Step   int          `json:"step,omitempty"`   // seconds per point
}

// ProblemViewData is GET /api/v1/problem-view: a problem with every failing path's history around its time.
type ProblemViewData struct {
	Problem *Problem `json:"problem"`
	// CanRetire: it is an outage of one machine or service every probe agrees on; RetireWhy says why not otherwise
	CanRetire bool          `json:"can_retire"`
	RetireWhy string        `json:"retire_why,omitempty"`
	From      time.Time     `json:"from"`
	To        time.Time     `json:"to"`
	Paths     []ProblemPath `json:"paths"`
}

// ProblemView: the problem with the history of its failing paths, from a while before it began (at least an hour,
// or half its length) to its end plus a while (or now).
func (b *Core) ProblemView(id int64, now time.Time) (ProblemViewData, bool) {
	b.mu.RLock()
	var p *Problem
	for _, q := range append(append([]*Problem(nil), b.problems...), b.recent...) {
		if q.ID == id {
			p = q
		}
	}
	if p == nil {
		b.mu.RUnlock()
		return ProblemViewData{}, false
	}
	end := now
	if !p.Closed.IsZero() {
		end = p.Closed
	}
	span := end.Sub(p.FirstSeen)
	from := p.FirstSeen.Add(-max(time.Hour, span/2))
	to := now
	if !p.Closed.IsZero() {
		if t := p.Closed.Add(max(15*time.Minute, span/4)); t.Before(now) {
			to = t
		}
	}
	v := ProblemViewData{Problem: p, From: from, To: to}
	if p.Kind == PDown && p.State != Closed {
		v.RetireWhy = b.retireCheck(p)
		v.CanRetire = v.RetireWhy == ""
	}
	keys := p.Explains
	if len(keys) > 40 {
		keys = keys[:40]
	}
	for _, k := range keys {
		pp := ProblemPath{Key: k, Name: k, Base: p.StartBase[k]}
		if tk := b.tasks[k]; tk != nil {
			pp.Name, pp.Probe, pp.Kind = tk.Name, tk.Probe, tk.Spec.Kind
		}
		if vd, ok := b.verdicts[k]; ok {
			pp.State, pp.Med = vd.State, vd.Med
			if pp.Base == 0 {
				pp.Base = vd.Base
			}
		}
		if pp.Base == 0 && b.hist[k] != nil {
			pp.Base = b.hist[k].Base
		}
		v.Paths = append(v.Paths, pp)
	}
	b.mu.RUnlock()
	for i := range v.Paths { // series reads lock on their own
		if pts, step, err := b.Series(v.Paths[i].Key, from, to); err == nil {
			if list, ok := pts.([]tsdb.Point); ok {
				v.Paths[i].Points, v.Paths[i].Step = list, int(step.Seconds())
			}
		}
	}
	return v, true
}

type apiErr string

func (e apiErr) Error() string { return string(e) }

const errNoCheck = apiErr("no such check")

// visible: the current problems the UI shows – a pending one below the notify limits (Problem.Quiet) only once it
// opens (lock held)
func (b *Core) visible() []*Problem {
	out := make([]*Problem, 0, len(b.problems))
	for _, p := range b.problems {
		if p.State == Pending && b.quietWhy(p) != "" { // worked out now: a problem carried over a restart has no mark yet
			continue
		}
		out = append(out, p)
	}
	return out
}

// History: problems of the last days (open, pending and closed).
func (b *Core) History(days int) []*Problem {
	b.mu.RLock()
	defer b.mu.RUnlock()
	cut := time.Now().Add(-time.Duration(days) * 24 * time.Hour)
	out := []*Problem{}
	out = append(out, b.visible()...)
	for _, p := range b.recent {
		if p.Closed.After(cut) {
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].FirstSeen.After(out[j].FirstSeen) })
	return out
}

// RouteView is the latest traceroute of one path: from a probe to an anchor or to another site's public address.
type RouteView struct {
	Probe   string       `json:"probe"`
	From    string       `json:"from"`
	To      string       `json:"to,omitempty"`     // target site (public address)
	Anchor  string       `json:"anchor,omitempty"` // target anchor (internet)
	Target  string       `json:"target"`
	Hops    []checks.Hop `json:"hops"`
	Reached bool         `json:"reached"`
	Since   time.Time    `json:"since"` // since when this route is seen unchanged
	Changes int          `json:"changes"`
	// Prev: the route before this one (when it changed), so the Geo map can say "was via …"
	Prev *RouteEntry `json:"prev,omitempty"`
}

// RouteViews lists the latest route of every traced path.
func (b *Core) RouteViews() []RouteView {
	b.mu.RLock()
	defer b.mu.RUnlock()
	out := []RouteView{}
	for k, tk := range b.tasks {
		list := b.routes[k]
		if !tk.Trace || len(list) == 0 {
			continue
		}
		last := list[len(list)-1]
		rv := RouteView{Probe: tk.Probe, From: tk.From, Target: tk.Target, Hops: last.Hops, Reached: last.Reach, Since: last.First, Changes: len(list) - 1}
		if len(list) > 1 {
			p := list[len(list)-2]
			rv.Prev = &p
		}
		if tk.Kind == KAnchor {
			rv.Anchor = tk.Subject
		} else {
			rv.To = tk.To
		}
		out = append(out, rv)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Probe != out[j].Probe {
			return out[i].Probe < out[j].Probe
		}
		return out[i].Target < out[j].Target
	})
	return out
}
