package paths

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/yniverz/netmap/internal/checks"
	"github.com/yniverz/netmap/internal/facts"
	"github.com/yniverz/netmap/internal/llm"
	"github.com/yniverz/netmap/internal/model"
	"github.com/yniverz/netmap/internal/notify"
	"github.com/yniverz/netmap/internal/overlay"
	"github.com/yniverz/netmap/internal/tsdb"
)

// ProbeConfig is one configured probe.
type ProbeConfig struct {
	Site  string // site id or label ("" = where its address places it)
	Token string
}

// NotifyShare is what probes get to send the "core unreachable" message themselves.
type NotifyShare struct {
	TelegramToken string `json:"telegram_token,omitempty"`
	TelegramChat  string `json:"telegram_chat,omitempty"`
}

// Config of the core.
type Config struct {
	DataDir   string
	Probes    map[string]ProbeConfig
	SelfName  string // the core's built-in probe
	SelfSite  string
	PeerPort  int // probes' peer listener port (for the URLs handed out)
	Notifier  notify.Notifier
	Share     *NotifyShare
	PublicURL string
	Version   string
	Log       *slog.Logger
	// LLM places routers whose names no rule reads (nil = off); Worker is its worker backend, if any
	LLM    llm.Backend
	Worker *llm.Queue
	// What goes out as a message (shown on the page either way): outages and certificates always; latency problems
	// only from NotifyLatency ms above normal (0 = all); loss problems not with QuietLoss. Problems below these limits
	// are shown only once they are open, not while pending.
	NotifyLatency float64
	QuietLoss     bool
}

// Hello is what a probe tells the core about itself.
type Hello struct {
	Version string        `json:"version"`
	MeshIP  string        `json:"mesh_ip"`
	LANIPs  []string      `json:"lan_ips"`
	Facts   *facts.Report `json:"facts,omitempty"`
}

// Peer is another probe a probe can ask about the core.
type Peer struct {
	Name string `json:"name"`
	Site string `json:"site"`
	URL  string `json:"url"`
}

// TaskResponse is a probe's work.
type TaskResponse struct {
	Probe     string        `json:"probe"`
	Site      string        `json:"site"`
	SiteLabel string        `json:"site_label"`
	Checks    []checks.Spec `json:"checks"`
	Peers     []Peer        `json:"peers"`
	PeerKey   string        `json:"peer_key"`
	Core      string        `json:"core"`
	CoreSite  string        `json:"core_site"`
	Notify    *NotifyShare  `json:"notify,omitempty"`
	PublicURL string        `json:"public_url,omitempty"`
}

type probeState struct {
	Probe
	LastSeen  time.Time     `json:"last_seen,omitzero"`
	FirstSeen time.Time     `json:"first_seen,omitzero"`
	Facts     *facts.Report `json:"facts,omitempty"` // the last report (neighbours go to the MAC table)
	Token     string        `json:"-"`
	CfgSite   string        `json:"-"`
}

// RouteEntry is one route seen for a path (first and last time).
type RouteEntry struct {
	First time.Time    `json:"first"`
	Last  time.Time    `json:"last"`
	Hops  []checks.Hop `json:"hops"`
	Reach bool         `json:"reached"`
}

// Rule changes how a component or check is handled.
type Rule struct {
	MuteUntil time.Time `json:"mute_until,omitzero"`
	Never     bool      `json:"never,omitempty"`      // never notify
	OpenAfter int       `json:"open_after,omitempty"` // minutes
	// RetiredAt: taken out of service (a machine or service) – its paths are off until one answers again
	RetiredAt time.Time `json:"retired_at,omitzero"`
	// NoQuality (on "site:<id>"): the site's paths leave their delay out of the other sites' quality charts – an
	// unsteady line there would show up in everyone's smoke; they still count for answers and loss
	NoQuality bool   `json:"no_quality,omitempty"`
	Note      string `json:"note,omitempty"`
}

// Core plans, collects, judges and diagnoses.
type Core struct {
	cfg Config

	mu       sync.RWMutex
	model    *model.Model
	ov       *overlay.Overlay
	topo     *Topology
	tasks    map[string]*Task // by key
	byProbe  map[string][]*Task
	probes   map[string]*probeState
	hist     map[string]*history
	series   map[string]*tsdb.Series
	routes   map[string][]RouteEntry
	verdicts map[string]Verdict
	suspects []Suspect
	problems []*Problem // pending + open
	recent   []*Problem // closed in the last days (also in problems.jsonl)
	rules    map[string]Rule
	peerKey  string
	lastID   int64
	macs     map[string]macSeen    // MAC -> address, from the probes' neighbour tables
	sigs     map[string]string     // check key -> what it measures (to keep history across renames)
	parked   map[string]parkedHist // key + "\x00" + sig -> history while the check measures something else
	pubMode  map[string]string     // site -> learned way to test its public address
	skip     map[string]string     // check key -> why it is no longer run
	noEcho   map[string]bool       // routers that never answer pings
	evalAt   time.Time

	sumMu    sync.Mutex // the check list's summaries, cached for a minute
	sums     map[string]Summary
	sumsAt   time.Time
	qcache   map[string]qcached // site quality, per site|scope|range
	notifyOK time.Time
	notifyEr string
	dirty    bool
	modelAt  time.Time
	started  time.Time
	geo      geoState
}

// New loads the core's state.
func New(cfg Config) (*Core, error) {
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	if cfg.PeerPort == 0 {
		cfg.PeerPort = 8471
	}
	b := &Core{cfg: cfg, tasks: map[string]*Task{}, byProbe: map[string][]*Task{}, probes: map[string]*probeState{},
		hist: map[string]*history{}, series: map[string]*tsdb.Series{}, routes: map[string][]RouteEntry{},
		verdicts: map[string]Verdict{}, rules: map[string]Rule{}, started: time.Now(),
		macs: map[string]macSeen{}, sigs: map[string]string{}, parked: map[string]parkedHist{}, pubMode: map[string]string{}, skip: map[string]string{}, noEcho: map[string]bool{}}
	if err := os.MkdirAll(filepath.Join(cfg.DataDir, "series"), 0o700); err != nil {
		return nil, err
	}
	for name, pc := range cfg.Probes {
		b.probes[name] = &probeState{Probe: Probe{Name: name}, Token: pc.Token, CfgSite: pc.Site}
	}
	if cfg.SelfName != "" {
		b.probes[cfg.SelfName] = &probeState{Probe: Probe{Name: cfg.SelfName, Core: true}, CfgSite: cfg.SelfSite}
	}
	b.load()
	b.geoLoad()
	if b.peerKey == "" {
		k := make([]byte, 24)
		rand.Read(k)
		b.peerKey = hex.EncodeToString(k)
		b.dirty = true
	}
	return b, nil
}

// ProbeName returns the probe a token belongs to ("" = none).
func (b *Core) ProbeName(tok string) string {
	if len(tok) < 24 {
		return ""
	}
	for name, p := range b.probes {
		if p.Token != "" && subtle.ConstantTimeCompare([]byte(tok), []byte(p.Token)) == 1 {
			return name
		}
	}
	return ""
}

// PeerKey: the shared key probes use between themselves (and with the core's peer listener).
func (b *Core) PeerKey() string { b.mu.RLock(); defer b.mu.RUnlock(); return b.peerKey }

// SetModel rebuilds topology and plan from a fresh map model.
func (b *Core) SetModel(m *model.Model, ov *overlay.Overlay) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.model, b.ov = m, ov
	b.modelAt = time.Now()
	b.replan()
}

func (b *Core) resolveSite(p *probeState) string {
	t := b.topo
	if p.CfgSite != "" {
		for _, s := range t.Sites {
			if strings.EqualFold(s.ID, p.CfgSite) || strings.EqualFold(s.Label, p.CfgSite) {
				return s.ID
			}
		}
	}
	if h := t.HostByAddr(p.MeshIP); h != nil && h.Site != "" {
		return h.Site
	}
	for _, a := range p.LANIPs {
		if s := t.SiteOfAddr(a); s != "" {
			return s
		}
	}
	return ""
}

// replan (lock held).
func (b *Core) replan() {
	if b.model != nil {
		b.topo = BuildTopology(b.model, b.ov)
		b.enrich(b.topo)
	}
	if b.topo == nil {
		return
	}
	b.applyLearned(b.topo)
	var probes []Probe
	coreSite := ""
	for _, p := range b.probes {
		p.Site = b.resolveSite(p)
		p.Host = ""
		if h := b.topo.HostByAddr(p.MeshIP); h != nil {
			p.Host = h.ID
		} else {
			for _, a := range p.LANIPs {
				if h := b.topo.HostByAddr(a); h != nil {
					p.Host = h.ID
				}
			}
		}
		if p.Core {
			coreSite = p.Site
		}
		if !p.LastSeen.IsZero() || p.Core {
			probes = append(probes, p.Probe)
		}
	}
	sort.Slice(probes, func(i, j int) bool { return probes[i].Name < probes[j].Name })
	tasks := Plan(b.topo, probes, coreSite)
	b.carry(tasks)
	b.tasks, b.byProbe = map[string]*Task{}, map[string][]*Task{}
	for _, tk := range tasks {
		b.tasks[tk.Key()] = tk
		b.byProbe[tk.Probe] = append(b.byProbe[tk.Probe], tk)
	}
}

// Tasks answers a probe asking for work.
func (b *Core) Tasks(name string, h Hello) TaskResponse {
	b.mu.Lock()
	defer b.mu.Unlock()
	p := b.probes[name]
	now := time.Now()
	changed := p.MeshIP != h.MeshIP || !slices.Equal(p.LANIPs, h.LANIPs) || p.LastSeen.IsZero()
	p.MeshIP, p.LANIPs, p.Version = h.MeshIP, h.LANIPs, h.Version
	if b.takeFacts(p, h.Facts, now) {
		changed = true
	}
	if p.FirstSeen.IsZero() {
		p.FirstSeen = now
	}
	p.LastSeen = now
	if changed {
		b.replan()
		b.dirty = true
	}
	resp := TaskResponse{Probe: name, Site: p.Site, PeerKey: b.peerKey, PublicURL: b.cfg.PublicURL}
	if b.topo != nil {
		if s := b.topo.Site(p.Site); s != nil {
			resp.SiteLabel = s.Label
		}
	}
	for _, tk := range b.byProbe[name] {
		if tk.Kind != KReport {
			resp.Checks = append(resp.Checks, tk.Spec)
		}
	}
	for _, q := range b.probes {
		if q.Core {
			resp.Core, resp.CoreSite = q.Name, q.Site
		}
		if q.Name != name && q.MeshIP != "" {
			resp.Peers = append(resp.Peers, Peer{Name: q.Name, Site: q.Site, URL: fmt.Sprintf("http://%s:%d", q.MeshIP, b.cfg.PeerPort)})
		}
	}
	sort.Slice(resp.Peers, func(i, j int) bool { return resp.Peers[i].Name < resp.Peers[j].Name })
	if !p.Core {
		resp.Notify = b.cfg.Share
	}
	return resp
}

func fileKey(k string) string {
	h := sha256.Sum256([]byte(k))
	safe := strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '.' {
			return r
		}
		return '_'
	}, strings.ToLower(k))
	if len(safe) > 80 {
		safe = safe[:80]
	}
	return safe + "-" + hex.EncodeToString(h[:4])
}

func (b *Core) seriesFor(key string) *tsdb.Series {
	if s := b.series[key]; s != nil {
		return s
	}
	s, err := tsdb.Open(filepath.Join(b.cfg.DataDir, "series", fileKey(key)+".nmts"))
	if err != nil {
		b.cfg.Log.Warn("series", "key", key, "err", err)
		return nil
	}
	b.series[key] = s
	return s
}

// Results takes a probe's measurements.
func (b *Core) Results(name string, rs []checks.Result) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	if p := b.probes[name]; p != nil {
		p.LastSeen = time.Now()
	}
	n := 0
	for _, r := range rs {
		key := r.Check + "|" + name
		if b.tasks[key] == nil {
			continue
		}
		r.Runner = name
		h := b.hist[key]
		if h == nil {
			h = &history{}
			b.hist[key] = h
		}
		h.add(r)
		if s := b.seriesFor(key); s != nil {
			_ = s.Add(tsdb.Sample{Time: r.Time, OK: r.Received > 0 && r.Error == "", Min: r.Min, Med: r.Med, Max: r.Max, Loss: r.Loss})
		}
		n++
	}
	b.dirty = b.dirty || n > 0
	return n
}

// Routes takes a probe's traceroutes.
func (b *Core) Routes(name string, rs []checks.Route) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	n := 0
	for _, r := range rs {
		key := r.Check + "|" + name
		if b.tasks[key] == nil {
			continue
		}
		r.Normalize()
		if len(r.Hops) == 0 { // a traceroute that got nothing back says nothing about the route
			continue
		}
		list := b.routes[key]
		if len(list) > 0 && checks.SameRoute(checks.Route{Hops: list[len(list)-1].Hops, Reached: list[len(list)-1].Reach}, r) {
			list[len(list)-1].Last = r.Time
		} else {
			list = append(list, RouteEntry{First: r.Time, Last: r.Time, Hops: r.Hops, Reach: r.Reached})
			if len(list) > 30 {
				list = list[len(list)-30:]
			}
		}
		b.routes[key] = list
		n++
	}
	b.dirty = b.dirty || n > 0
	return n
}

// Run evaluates every 30 s, refreshes normal levels every 15 min and saves state.
func (b *Core) Run(ctx context.Context) {
	eval := time.NewTicker(30 * time.Second)
	base := time.NewTicker(15 * time.Minute)
	save := time.NewTicker(2 * time.Minute)
	defer eval.Stop()
	defer base.Stop()
	defer save.Stop()
	b.baselines()
	go b.geoLoop(ctx)
	for {
		select {
		case <-ctx.Done():
			b.save()
			return
		case <-eval.C:
			b.Evaluate(ctx, time.Now())
		case <-base.C:
			b.baselines()
		case <-save.C:
			b.save()
		}
	}
}

// baselines recomputes the normal level of every path from its last 24 h.
func (b *Core) baselines() {
	b.mu.RLock()
	keys := make([]string, 0, len(b.hist))
	for k, h := range b.hist {
		// hourly; at once for a normal level without its spread (learned by an older version)
		if time.Since(h.BaseAt) > time.Hour || h.Base > 0 && h.Spread == 0 {
			keys = append(keys, k)
		}
	}
	b.mu.RUnlock()
	now := time.Now()
	for _, k := range keys {
		b.mu.Lock()
		s := b.seriesFor(k)
		b.mu.Unlock()
		if s == nil {
			continue
		}
		pts, _, err := s.Read(now.Add(-24*time.Hour), now)
		if err != nil {
			continue
		}
		var meds, losses []float64
		for _, p := range pts {
			if p.NOK > 0 {
				meds = append(meds, p.Med)
				losses = append(losses, p.Loss)
			}
		}
		base, spread, loss, ok := baseline(meds, losses)
		b.mu.Lock()
		if h := b.hist[k]; h != nil && ok {
			// not enough history yet (< 60 periods): BaseAt stays, so the next round (15 min) tries again
			h.BaseAt = now
			h.Base, h.Spread, h.BaseLoss = base, max(spread, 0.01), loss
		}
		b.mu.Unlock()
	}
}

// Evaluate judges every path, diagnoses and moves problems along.
func (b *Core) Evaluate(ctx context.Context, now time.Time) {
	b.mu.Lock()
	if b.topo == nil {
		b.mu.Unlock()
		return
	}
	ev := make([]Evidence, 0, len(b.tasks))
	verdicts := map[string]Verdict{}
	var certs []Suspect
	back := map[string]bool{} // retired components that answer again
	for key, tk := range b.tasks {
		if tk.Trace {
			continue
		}
		var v Verdict
		if tk.Kind == KReport {
			v = b.reportVerdict(tk.Probe, now)
		} else if b.silent(tk.Probe, now) {
			v = Verdict{State: Unknown, Err: "probe silent"} // its last results say nothing about now
		} else if h := b.hist[key]; h != nil {
			v = h.judge(tk.Spec.Kind, tk.Interval, now)
			if tk.NoLoss && v.Loss > 0 {
				v.Loss = 0
				if v.Latency <= 0 {
					v.State = OK
				}
			}
			if !h.Cert.IsZero() && h.Cert.Sub(now) < 14*24*time.Hour && v.State != Unknown {
				certs = append(certs, Suspect{Kind: "cert", Components: []string{"svc:" + tk.Subject}, Explains: []string{key}})
			}
		} else {
			v = Verdict{State: Unknown}
		}
		v = b.retiredOff(tk, v, back)
		verdicts[key] = v
		ev = append(ev, Evidence{Key: key, Path: tk.Path, Verdict: v})
	}
	sort.Slice(ev, func(i, j int) bool { return ev[i].Key < ev[j].Key })
	// a provider router that doesn't answer while the internet works from the same probe only stopped answering
	// pings (routers do that) – no vote; together with the internet paths it tells the provider from the uplink
	for i, e := range ev {
		tk := b.tasks[e.Key]
		if tk == nil || tk.Kind != KISP || e.Verdict.State != Down {
			continue
		}
		for k, v := range verdicts {
			if strings.HasPrefix(k, "anchor:") && strings.HasSuffix(k, "|"+tk.Probe) && v.State == OK {
				ev[i].Verdict = Verdict{State: Unknown, Err: "no reply while the internet works – the router only ignores pings", Last: e.Verdict.Last}
				verdicts[e.Key] = ev[i].Verdict
				break
			}
		}
	}
	sus := append(Diagnose(ev), dedupeCerts(certs)...)
	b.verdicts, b.suspects, b.evalAt = verdicts, sus, now
	isp := b.providerRouters(b.topo)
	if a, c, d := b.publicModes(), b.backendSkips(verdicts), b.silentRouters(); a || c || d || !maps.Equal(isp, b.topo.ISP) {
		b.replan()
	}
	msgs := b.advance(sus, now)
	msgs = append(msgs, b.unretire(back, now)...)
	b.mu.Unlock()
	for _, m := range msgs {
		b.send(ctx, m)
	}
}

func dedupeCerts(in []Suspect) []Suspect {
	by := map[string]*Suspect{}
	var out []Suspect
	for _, s := range in {
		if p := by[s.Components[0]]; p != nil {
			p.Explains = append(p.Explains, s.Explains...)
			continue
		}
		out = append(out, s)
		by[s.Components[0]] = &out[len(out)-1]
	}
	return out
}

// SilentAfter: a probe without reports for this long is silent – its paths are unknown, its report path down.
const SilentAfter = 2 * time.Minute

func (b *Core) silent(probe string, now time.Time) bool {
	p := b.probes[probe]
	return p != nil && !p.Core && !p.LastSeen.IsZero() && now.Sub(p.LastSeen) > SilentAfter
}

func (b *Core) reportVerdict(probe string, now time.Time) Verdict {
	p := b.probes[probe]
	if p == nil || p.LastSeen.IsZero() {
		return Verdict{State: Unknown}
	}
	v := Verdict{State: OK, Last: p.LastSeen} // reports say whether the way is open, nothing about loss or latency
	if now.Sub(p.LastSeen) > SilentAfter {
		v = Verdict{State: Down, Last: p.LastSeen, Err: "no report since " + p.LastSeen.Format("15:04")}
	}
	return v
}

// advance updates problems from this round's suspects (lock held) and returns messages to send.
func (b *Core) advance(sus []Suspect, now time.Time) []string {
	l := Labeler{T: b.topo}
	var msgs []string
	seen := map[*Problem]bool{}
	merged := map[*Problem]*Problem{}
	// big suspects first: they absorb the fragments an outage shows while it is still being detected
	sort.SliceStable(sus, func(i, j int) bool { return len(sus[i].Explains) > len(sus[j].Explains) })
	for _, s := range sus {
		var p *Problem
		for _, q := range b.problems {
			if seen[q] || merged[q] != nil || !q.matches(s) {
				continue
			}
			if p == nil || q.FirstSeen.Before(p.FirstSeen) || q.State == Open && p.State != Open {
				if p != nil {
					merged[p] = q
				}
				p = q
			} else {
				merged[q] = p
			}
		}
		if p == nil {
			b.lastID++
			p = &Problem{ID: b.lastID, Kind: s.Kind, State: Pending, FirstSeen: now, StableSince: now}
			b.problems = append(b.problems, p)
		}
		seen[p] = true
		if !slices.Equal(p.Components, s.Components) {
			p.StableSince = now
		}
		p.Components, p.Explains, p.LastSeen = s.Components, s.Explains, now
		p.From = sitesOf(s.Explains, b.tasks, l)
		p.Detail = b.detail(s)

		p.Routes = b.routeChanges(s, p.FirstSeen, now)
		p.Evidence = append(append([]string(nil), p.Routes...), b.evidence(s, l)...)
		if s.Kind == PLatency {
			if p.StartBase == nil {
				p.StartBase = map[string]float64{}
			}
			for _, k := range s.Explains {
				if _, ok := p.StartBase[k]; !ok && b.verdicts[k].Base > 0 {
					p.StartBase[k] = b.verdicts[k].Base
				}
			}
		}
		p.Labels = map[string]string{}
		for _, c := range s.Components {
			p.Labels[c] = l.Label(c)
			if id, ok := strings.CutPrefix(c, "check:"); ok {
				for _, k := range s.Explains {
					if tk := b.tasks[k]; tk != nil && tk.ID == id {
						p.Labels[c] = tk.Name
						break
					}
				}
			}
		}
		p.Title = titleOf(s.Kind, s.Components, p.Labels, p.Detail)
		if s.Intermittent { // some paths through it slow, others fine: delay that comes and goes
			p.Title = strings.Replace(p.Title, "Slow: ", "Slow at times: ", 1)
		}
		p.openAfter = openAfter(s.Kind, s.Components, b.tasks, s.Explains)
		if s.Kind == PLatency && !b.bigJump(s) && len(p.Routes) == 0 {
			// a small level shift without a route change opens only when it stays (the morning backup run that
			// slows the LAN for ~20 min must not become a problem); a jump or a new route opens after 10 min
			p.openAfter = max(p.openAfter, 40*time.Minute)
		}
		p.Silent = silentFor(s.Components, b.topo, b.tasks, s.Explains)
		r := b.ruleFor(s.Components, s.Explains)
		if r.OpenAfter > 0 {
			p.openAfter = time.Duration(r.OpenAfter) * time.Minute
		}
		if r.Never || now.Before(r.MuteUntil) {
			p.Silent = true
		}
		if p.Kind == PLoss || p.Kind == PLatency {
			cur := b.peakOf(s)
			p.Peak = max(p.Peak, cur)
			p.Held = max(p.Held, p.hold(now, cur))
		}
		p.Quiet = b.quietWhy(p)
		if p.Quiet != "" {
			p.Silent = true
		}
		if p.State == Pending && now.Sub(p.FirstSeen) >= p.openAfter && now.Sub(p.StableSince) >= time.Minute {
			p.State, p.Opened = Open, now
			b.dirty = true
			if !p.Silent {
				msgs = append(msgs, b.message(p, "open", now))
				p.Notified, p.NotifiedAt, p.sentComps = true, now, p.Components
			}
		} else if p.State == Open && !p.Notified && !p.Silent {
			// open but quiet so far (below the notify limit, or muted) – now it counts
			msgs = append(msgs, b.message(p, "open", now))
			p.Notified, p.NotifiedAt, p.sentComps = true, now, p.Components
		} else if p.State == Open && p.Notified && !slices.Equal(p.Components, p.sentComps) && now.Sub(p.NotifiedAt) >= 10*time.Minute && !p.Silent &&
			(p.Kind == PDown || !overlaps(p.Components, p.sentComps)) {
			// the cause changed – an outage also when it narrows or widens; a slowdown or loss only when it moved
			// somewhere else (which of its alternatives it is changes all the time and isn't news)
			msgs = append(msgs, b.message(p, "update", now))
			p.NotifiedAt, p.sentComps = now, p.Components
		}
	}
	keep := b.problems[:0]
	for _, p := range b.problems {
		if into := merged[p]; into != nil && !seen[p] {
			// part of a bigger cause now: no message of its own (the bigger one says what is going on)
			if p.State == Open {
				p.State, p.Closed, p.Detail, p.Outcome = Closed, now, fmt.Sprintf(" (merged into #%d)", into.ID), "merged"
				b.recent = append(b.recent, p)
				b.logProblem(p)
				if p.Notified && !into.Notified && into.State == Open && b.quietWhy(into) == "" {
					into.Notified, into.NotifiedAt = true, now
				}
			}
			continue
		}
		switch {
		case seen[p]:
			keep = append(keep, p)
		case p.State == Pending && now.Sub(p.LastSeen) > 2*time.Minute:
			// never became a problem
		case p.State == Open && now.Sub(p.LastSeen) >= 5*time.Minute:
			p.State, p.Closed, p.Outcome = Closed, p.LastSeen, "resolved"
			if p.Kind == PLatency && b.stillShifted(p) {
				p.Outcome = "new normal"
			}
			// not for one below the limits (sent before they applied, or by the old peak that counted spikes)
			if p.Notified && b.quietWhy(p) == "" {
				msgs = append(msgs, b.message(p, "closed", now))
			}
			b.recent = append(b.recent, p)
			b.logProblem(p)
			b.dirty = true
		default:
			keep = append(keep, p)
		}
	}
	b.problems = keep
	cut := now.Add(-7 * 24 * time.Hour)
	for len(b.recent) > 0 && b.recent[0].Closed.Before(cut) {
		b.recent = b.recent[1:]
	}
	return msgs
}

// quietWhy: why a problem is shown but not sent ("" = it is sent): loss problems with QuietLoss, latency
// problems below NotifyLatency ms above normal (the most they kept for HeldFor so far, see Problem.Held).
// Outages and certificates always go out.
func (b *Core) quietWhy(p *Problem) string {
	switch p.Kind {
	case PLoss:
		if b.cfg.QuietLoss {
			return "loss is not notified"
		}
	case PLatency:
		if b.cfg.NotifyLatency > 0 && p.Held < b.cfg.NotifyLatency {
			return fmt.Sprintf("below +%.0f ms for %.0f min", b.cfg.NotifyLatency, HeldFor.Minutes())
		}
	}
	return ""
}

func (b *Core) ruleFor(comps, explains []string) Rule {
	var r Rule
	merge := func(x Rule) {
		if x.MuteUntil.After(r.MuteUntil) {
			r.MuteUntil = x.MuteUntil
		}
		r.Never = r.Never || x.Never
		if x.OpenAfter > r.OpenAfter {
			r.OpenAfter = x.OpenAfter
		}
	}
	allRuled := len(comps) > 0
	for _, c := range comps {
		x, ok := b.rules[c]
		if !ok {
			id := strings.TrimPrefix(c, "check:")
			x, ok = b.rules["check:"+id]
		}
		allRuled = allRuled && ok
		merge(x)
	}
	if !allRuled {
		// a rule silences only when every alternative is covered by one
		r.Never, r.MuteUntil = false, time.Time{}
		for _, c := range comps {
			if x, ok := b.rules[c]; ok && x.OpenAfter > r.OpenAfter {
				r.OpenAfter = x.OpenAfter
			}
		}
	}
	for _, k := range explains {
		id, _, _ := strings.Cut(k, "|")
		if x, ok := b.rules["check:"+id]; ok && len(comps) == 1 && strings.HasPrefix(comps[0], "check:") {
			merge(x)
		}
	}
	return r
}

// bigJump: one of the suspect's paths is slow by the coarse rule (not just a small level shift).
func (b *Core) bigJump(s Suspect) bool {
	for _, k := range s.Explains {
		if b.verdicts[k].LatBig {
			return true
		}
	}
	return false
}

// stillShifted: a latency problem's paths are still at least half its peak above where they were when it began –
// it went away because the normal level caught up, not because the paths got faster again.
func (b *Core) stillShifted(p *Problem) bool {
	peak := p.Peak
	if p.Held > 0 {
		peak = p.Held // a spike doesn't set what "half of it" means
	}
	if peak <= 0 {
		return false
	}
	var shifts []float64
	for k, base := range p.StartBase {
		if v := b.verdicts[k]; v.Med > 0 && base > 0 {
			shifts = append(shifts, v.Med-base)
		}
	}
	if len(shifts) == 0 {
		return false
	}
	sort.Float64s(shifts)
	return shifts[len(shifts)/2] >= peak/2
}

// routeChanges: traceroutes through the suspect's components (or of its failing checks) that changed from 15 min
// before the problem began until now – evidence, never a problem of their own.
func (b *Core) routeChanges(s Suspect, since, now time.Time) []string {
	comps := map[string]bool{}
	ids := map[string]bool{}
	for _, c := range s.Components {
		comps[c] = true
		if id, ok := strings.CutPrefix(c, "check:"); ok {
			ids["tr:"+id] = true
		}
	}
	for _, k := range s.Explains {
		if tk := b.tasks[k]; tk != nil {
			ids["tr:"+tk.ID] = true
		}
	}
	from := since.Add(-15 * time.Minute)
	var keys []string
	for k, tk := range b.tasks {
		if !tk.Trace {
			continue
		}
		hit := ids[tk.ID]
		for _, c := range tk.Path {
			hit = hit || comps[c]
		}
		if hit {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	var out []string
	for _, k := range keys {
		tk, list := b.tasks[k], b.routes[k]
		for i := len(list) - 1; i >= 1; i-- {
			if list[i].First.Before(from) || list[i].First.After(now) {
				continue
			}
			out = append(out, fmt.Sprintf("route %s → %s changed %s: %s", tk.Probe, tk.Target, list[i].First.Local().Format("15:04"), routeDiff(list[i-1].Hops, list[i].Hops)))
			break
		}
		if len(out) == 3 {
			break
		}
	}
	return out
}

// routeDiff says in a few words where two routes part.
func routeDiff(old, cur []checks.Hop) string {
	name := func(h checks.Hop) string {
		if h.IP == "" {
			return "*"
		}
		if h.Name != "" {
			return h.IP + " (" + h.Name + ")"
		}
		return h.IP
	}
	for i := 0; i < len(cur) || i < len(old); i++ {
		var o, c checks.Hop
		if i < len(old) {
			o = old[i]
		}
		if i < len(cur) {
			c = cur[i]
		}
		if o.IP == c.IP {
			continue
		}
		d := fmt.Sprintf("hop %d now %s, was %s", i+1, name(c), name(o))
		if len(cur) != len(old) {
			d += fmt.Sprintf("; %d hops, were %d", len(cur), len(old))
		}
		return d
	}
	return "same hops, other answers"
}

// peakOf: the suspect's size now – the median (the lower one of an even count) of its paths' loss %, or of their
// extra ms. Latency comes from ping/TCP paths when it has any: an HTTP check also carries the server's time (a
// sign-in that hangs for seconds), which says nothing about the way there.
func (b *Core) peakOf(s Suspect) float64 {
	var vals, web []float64
	for _, k := range s.Explains {
		v := b.verdicts[k]
		switch {
		case s.Kind == PLoss:
			vals = append(vals, v.LossPct)
		case v.Base <= 0:
		case b.tasks[k] != nil && b.tasks[k].Spec.Kind == checks.HTTP:
			web = append(web, v.Med-v.Base)
		default:
			vals = append(vals, v.Med-v.Base)
		}
	}
	if len(vals) == 0 {
		vals = web
	}
	if len(vals) == 0 {
		return 0
	}
	sort.Float64s(vals)
	return vals[(len(vals)-1)/2]
}

func (b *Core) detail(s Suspect) string {
	switch s.Kind {
	case PLoss:
		return fmt.Sprintf(" (%.1f %% loss)", b.peakOf(s))
	case PLatency:
		return fmt.Sprintf(" (+%.0f ms)", b.peakOf(s))
	case "cert":
		for _, k := range s.Explains {
			if h := b.hist[k]; h != nil && !h.Cert.IsZero() {
				return " (" + h.Cert.Format("2006-01-02") + ")"
			}
		}
	}
	return ""
}

// evidence: the failing paths in short, and what NetBird shows offline around the suspect.
func (b *Core) evidence(s Suspect, l Labeler) []string {
	var out []string
	byName := map[string][]string{}
	var names []string
	for _, k := range s.Explains {
		tk := b.tasks[k]
		if tk == nil {
			continue
		}
		if _, ok := byName[tk.Name]; !ok {
			names = append(names, tk.Name)
		}
		byName[tk.Name] = append(byName[tk.Name], tk.Probe)
	}
	sort.Strings(names)
	for i, n := range names {
		if i == 12 {
			out = append(out, fmt.Sprintf("… and %d more", len(names)-12))
			break
		}
		out = append(out, n+" (from "+strings.Join(byName[n], ", ")+")")
	}
	sites := map[string]bool{}
	for _, c := range s.Components {
		if k, rest, ok := strings.Cut(c, ":"); ok && (k == "uplink" || k == "lan" || k == "gw") {
			sites[rest] = true
		}
	}
	for _, h := range sortedHosts(b.topo) {
		if sites[h.Site] && h.Kind == "peer" && h.Role == RoleInfra && !h.Online {
			out = append(out, "NetBird shows "+h.Label+" offline")
		}
	}
	return out
}

func (b *Core) message(p *Problem, what string, now time.Time) string {
	icon := map[string]string{PDown: "🔴", PLoss: "🟠", PLatency: "🟠", "cert": "🟡"}[p.Kind]
	var sb strings.Builder
	switch what {
	case "closed":
		if p.Outcome == "new normal" {
			fmt.Fprintf(&sb, "🔵 New normal: %s\nthe higher latency since %s stayed – it is the normal level now", strings.TrimPrefix(strings.TrimPrefix(p.Title, "Slow at times: "), "Slow: "), p.FirstSeen.Local().Format("15:04"))
			for _, r := range p.Routes {
				sb.WriteString("\n· " + r)
			}
			break
		}
		fmt.Fprintf(&sb, "🟢 Resolved: %s\nafter %s", p.Title, dur(p.Closed.Sub(p.FirstSeen)))
	case "update":
		fmt.Fprintf(&sb, "%s Now: %s\nsince %s", icon, p.Title, p.FirstSeen.Local().Format("15:04"))
	default:
		fmt.Fprintf(&sb, "%s %s\nsince %s · %d checks", icon, p.Title, p.FirstSeen.Local().Format("15:04"), len(p.Explains))
		if len(p.From) > 0 {
			sb.WriteString(" · seen from " + strings.Join(p.From, ", "))
		}
		for i, e := range p.Evidence {
			if i == 5 {
				break
			}
			sb.WriteString("\n· " + e)
		}
	}
	if b.cfg.PublicURL != "" {
		fmt.Fprintf(&sb, "\n%s/#problem=%d", strings.TrimRight(b.cfg.PublicURL, "/"), p.ID)
	}
	return sb.String()
}

func dur(d time.Duration) string {
	switch {
	case d < time.Hour:
		return fmt.Sprintf("%d min", int(d.Minutes()+0.5))
	case d < 48*time.Hour:
		return fmt.Sprintf("%.1f h", d.Hours())
	}
	return fmt.Sprintf("%.0f days", d.Hours()/24)
}

func (b *Core) send(ctx context.Context, msg string) {
	if b.cfg.Notifier == nil {
		b.cfg.Log.Info("problem (no notifier)", "msg", msg)
		return
	}
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	err := b.cfg.Notifier.Send(cctx, msg)
	first, _, _ := strings.Cut(msg, "\n")
	b.mu.Lock()
	if err != nil {
		b.notifyEr = err.Error()
		b.cfg.Log.Warn("notification failed", "err", err, "msg", first)
	} else {
		b.notifyOK, b.notifyEr = time.Now(), ""
		b.cfg.Log.Info("notification sent", "msg", first)
	}
	b.mu.Unlock()
}

// TestNotify sends a test message.
func (b *Core) TestNotify(ctx context.Context) error {
	if b.cfg.Notifier == nil {
		return fmt.Errorf("no notifier configured")
	}
	return b.cfg.Notifier.Send(ctx, "netmap: test message")
}

// Health: reasons the monitoring isn't working (empty = fine).
func (b *Core) Health(now time.Time) []string {
	b.mu.RLock()
	defer b.mu.RUnlock()
	var why []string
	if now.Sub(b.started) < 3*time.Minute {
		return nil // just started: nothing measured yet is no failure
	}
	if b.evalAt.IsZero() || now.Sub(b.evalAt) > 2*time.Minute {
		why = append(why, "diagnosis not running")
	}
	if p := b.probes[b.cfg.SelfName]; p != nil && b.cfg.SelfName != "" {
		fresh := false
		for _, tk := range b.byProbe[p.Name] {
			if h := b.hist[tk.Key()]; h != nil && len(h.Ring) > 0 && now.Sub(h.Ring[len(h.Ring)-1].T) < 3*time.Minute {
				fresh = true
				break
			}
		}
		if !fresh && now.Sub(b.modelAt) > 3*time.Minute {
			why = append(why, "built-in probe not measuring")
		}
	}
	if b.notifyEr != "" {
		why = append(why, "notifications failing")
	}
	return why
}

// ---- persistence ----

type stateFile struct {
	Hist     map[string]*history     `json:"hist"`
	Routes   map[string][]RouteEntry `json:"routes"`
	Probes   map[string]*probeState  `json:"probes"`
	Problems []*Problem              `json:"problems"`
	Recent   []*Problem              `json:"recent"`
	Rules    map[string]Rule         `json:"rules"`
	PeerKey  string                  `json:"peer_key"`
	LastID   int64                   `json:"last_id"`
	MACs     map[string]macSeen      `json:"macs,omitempty"`
	Sigs     map[string]string       `json:"sigs,omitempty"`
	PubModes map[string]string       `json:"public_modes,omitempty"`
	Skipped  map[string]string       `json:"skipped,omitempty"`
	NoEcho   map[string]bool         `json:"no_echo_v2,omitempty"` // v2: the rc.15–rc.18 list was wrong (a cascade)
}

func (b *Core) statePath() string { return filepath.Join(b.cfg.DataDir, "paths-state.json") }

func (b *Core) load() {
	raw, err := os.ReadFile(b.statePath())
	if err != nil {
		return
	}
	var st stateFile
	if err := json.Unmarshal(raw, &st); err != nil {
		b.cfg.Log.Warn("state file unreadable, starting fresh", "err", err)
		return
	}
	if st.Hist != nil {
		b.hist = st.Hist
	}
	if st.Routes != nil {
		b.routes = st.Routes
		for k, list := range b.routes { // drop empty traceroutes stored before 1.4.3
			kept := list[:0]
			for _, e := range list {
				if len(e.Hops) > 0 {
					kept = append(kept, e)
				}
			}
			b.routes[k] = kept
		}
	}
	for name, p := range st.Probes {
		if cur := b.probes[name]; cur != nil {
			cur.MeshIP, cur.LANIPs, cur.LastSeen, cur.FirstSeen, cur.Version, cur.Facts = p.MeshIP, p.LANIPs, p.LastSeen, p.FirstSeen, p.Version, p.Facts
		}
	}
	b.problems, b.recent = st.Problems, st.Recent
	for _, p := range b.problems {
		p.sentComps = p.Components
	}
	if st.Rules != nil {
		b.rules = st.Rules
	}
	b.peerKey, b.lastID = st.PeerKey, st.LastID
	for _, m := range []struct {
		dst *map[string]string
		src map[string]string
	}{{&b.sigs, st.Sigs}, {&b.pubMode, st.PubModes}, {&b.skip, st.Skipped}} {
		if m.src != nil {
			*m.dst = m.src
		}
	}
	if st.MACs != nil {
		b.macs = st.MACs
	}
	if st.NoEcho != nil {
		b.noEcho = st.NoEcho
	}
}

func (b *Core) save() {
	b.mu.Lock()
	if !b.dirty {
		b.mu.Unlock()
		return
	}
	raw, err := json.Marshal(stateFile{Hist: b.hist, Routes: b.routes, Probes: b.probes, Problems: b.problems, Recent: b.recent,
		Rules: b.rules, PeerKey: b.peerKey, LastID: b.lastID, MACs: b.macs, Sigs: b.sigs, PubModes: b.pubMode, Skipped: b.skip, NoEcho: b.noEcho})
	b.dirty = false
	b.mu.Unlock()
	if err != nil {
		b.cfg.Log.Error("encode state", "err", err)
		return
	}
	tmp := b.statePath() + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err == nil {
		err = os.Rename(tmp, b.statePath())
	}
	if err != nil {
		b.cfg.Log.Error("save state", "err", err)
	}
}

// Close saves and closes the series files.
func (b *Core) Close() {
	b.mu.Lock()
	b.dirty = true
	b.mu.Unlock()
	b.save()
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, s := range b.series {
		s.Close()
	}
}

func (b *Core) logProblem(p *Problem) {
	f, err := os.OpenFile(filepath.Join(b.cfg.DataDir, "problems.jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	raw, _ := json.Marshal(p)
	f.Write(append(raw, '\n'))
}
