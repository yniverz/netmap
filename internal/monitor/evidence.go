package monitor

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/yniverz/netmap/internal/checks"
	"github.com/yniverz/netmap/internal/model"
	"github.com/yniverz/netmap/internal/nbstatus"
	"github.com/yniverz/netmap/internal/tsdb"
)

// ID names an incident for good: its check, runner, kind and start (the event log's start time).
func (in Incident) ID() string {
	return fmt.Sprintf("%s|%s|%s|%d", in.Check, in.By, in.Kind, in.Start.Unix())
}

// FindIncident returns the incident with this ID (current or past), if the event log still has it.
func (m *Monitor) FindIncident(id string) (Incident, bool) {
	all := m.Incidents("", 1000, time.Time{})
	for _, in := range append(all.Current, all.Past...) {
		if in.ID() == id {
			return in, true
		}
	}
	return Incident{}, false
}

// EvidencePoint is one (downsampled) measurement period.
type EvidencePoint struct {
	Time time.Time `json:"t"`
	Med  float64   `json:"med"`  // ms; 0 when nothing answered
	Max  float64   `json:"max"`  // ms
	Loss float64   `json:"loss"` // 0..1
	OK   bool      `json:"ok"`   // at least one answer
}

// CheckEvidence is one check as one runner measured it around the incidents.
type CheckEvidence struct {
	ID       string          `json:"id"`
	Name     string          `json:"name"`
	Kind     string          `json:"kind"`
	Target   string          `json:"target"`
	Port     int             `json:"port,omitempty"`
	By       string          `json:"by"`
	Group    []string        `json:"group,omitempty"`
	Node     string          `json:"node,omitempty"`
	Layer    string          `json:"layer,omitempty"`
	Peer     bool            `json:"peer,omitempty"`
	Why      string          `json:"why"`      // incident | also unusual | site gateway | site public address | front door | same host
	Baseline float64         `json:"baseline"` // median latency in the 24 h before the window (ms), 0 = unknown
	BaseLoss float64         `json:"base_loss"`
	Peak     float64         `json:"peak"`      // highest median in the window
	PeakLoss float64         `json:"peak_loss"` // highest loss in the window
	DownMin  int             `json:"down_min"`  // minutes without any answer in the window
	Step     time.Duration   `json:"step"`      // spacing of Points
	Points   []EvidencePoint `json:"points"`
	Link     *nbstatus.Link  `json:"link,omitempty"` // how netmap's NetBird client reaches the peer – now, not then
	// PeerNow: what NetBird management says about the peer now (peer checks only)
	PeerNow *PeerNow `json:"peer_now,omitempty"`
}

// PeerNow is NetBird management's view of a peer at the time of the analysis.
type PeerNow struct {
	Connected    bool      `json:"connected"`
	LoginExpired bool      `json:"login_expired,omitempty"`
	LastSeen     time.Time `json:"last_seen,omitzero"`
	OS           string    `json:"os,omitempty"`
	Version      string    `json:"version,omitempty"`
}

// RouteChange is a confirmed change of a traceroute (or underlay) route inside the window.
type RouteChange struct {
	Check    string       `json:"check"` // the ping check the route belongs to
	Name     string       `json:"name"`
	By       string       `json:"by"`
	Underlay bool         `json:"underlay,omitempty"`
	At       time.Time    `json:"at"`
	Before   checks.Route `json:"before"`
	After    checks.Route `json:"after"`
}

// QuietGroup counts the checks of a map group that stayed normal.
type QuietGroup struct {
	Group  string `json:"group"`
	Normal int    `json:"normal"`
}

// Evidence is everything netmap itself knows about a set of incidents: the checks involved and the ones
// around them, other events, route changes and known patterns. Names are real; redaction happens later.
type Evidence struct {
	From      time.Time            `json:"from"`
	To        time.Time            `json:"to"`
	Now       time.Time            `json:"now"`
	Incidents []Incident           `json:"incidents"`
	Checks    []CheckEvidence      `json:"checks"`
	Events    []Event              `json:"events"`
	Routes    []RouteChange        `json:"routes"`
	Patterns  []PatternInfo        `json:"patterns"`
	Quiet     []QuietGroup         `json:"quiet"`
	Probes    map[string]time.Time `json:"probes,omitempty"` // last contact of each probe
	// Onset: the incidents lasted longer than evMaxSpan – the window covers how they began (the incident
	// checks themselves are shown over their whole duration, coarser)
	Onset bool `json:"onset,omitempty"`
	// Earlier: incidents of the same checks in the 7 days before (recurring problems), newest first
	Earlier []Incident `json:"earlier,omitempty"`
}

const (
	evBefore       = 30 * time.Minute // window before the first incident starts
	evAfter        = 15 * time.Minute // and after the last one ends
	evMaxPoints    = 90               // per incident check
	evMaxPointsRel = 48               // per related check
	evMaxRelated   = 24
	evMaxAnchors   = 12
	evMaxEvents    = 120
	evMaxRoutes    = 30
	evMaxSpan      = 4 * time.Hour // longer incidents: the window covers their onset
	evOnsetAfter   = 90 * time.Minute
)

// Evidence collects what netmap knows around these incidents. md is the current map (for gateways and
// public addresses of the sites involved); it may be nil.
func (m *Monitor) Evidence(incs []Incident, md *model.Model) Evidence {
	now := time.Now().UTC()
	ev := Evidence{Now: now, Incidents: incs}
	if len(incs) == 0 {
		return ev
	}
	from, to := incs[0].Start, time.Time{}
	for _, in := range incs {
		if in.Start.Before(from) {
			from = in.Start
		}
		end := in.End
		if in.Open || end.IsZero() {
			end = now
		}
		if end.After(to) {
			to = end
		}
	}
	// earlier incidents of the same checks (before taking m.mu: Incidents locks it itself)
	same := map[string]bool{}
	this := map[string]bool{}
	for _, in := range incs {
		this[in.ID()] = true
		same[trimTrace(in.Check)] = true
		for _, mb := range in.Members {
			same[mb.Check] = true
		}
	}
	all := m.Incidents("", 1000, time.Time{})
	for _, in := range all.Past {
		if this[in.ID()] || !same[trimTrace(in.Check)] || in.Kind == EvRoute || in.Kind == EvPattern || in.Kind == EvLearned ||
			!in.Start.Before(from) || from.Sub(in.Start) > 7*24*time.Hour {
			continue
		}
		in.Members = nil
		ev.Earlier = append(ev.Earlier, in)
		if len(ev.Earlier) == 25 {
			break
		}
	}
	spanFrom, spanTo := from, to // the incidents' whole duration
	from, to = from.Add(-evBefore), to.Add(evAfter)
	if to.Sub(from) > evMaxSpan {
		to, ev.Onset = spanFrom.Add(evOnsetAfter), true
	}
	if to.After(now) {
		to = now
	}
	if spanTo.After(now) {
		spanTo = now
	}
	ev.From, ev.To = from, to

	// which checks the incidents are about (group incidents: their members)
	type ck struct{ check, by string }
	involved := map[ck]bool{}
	involvedCheck := map[string]bool{}
	for _, in := range incs {
		if in.Kind == EvGroup {
			for _, mb := range in.Members {
				involved[ck{mb.Check, mb.By}] = true
				involvedCheck[mb.Check] = true
			}
			continue
		}
		involved[ck{trimTrace(in.Check), in.By}] = true
		involvedCheck[trimTrace(in.Check)] = true
	}

	m.mu.Lock()
	type cand struct {
		c  *Check
		by string
		s  *tsdb.Series
	}
	var cands []cand
	sites := map[string]bool{}
	hosts := map[string]bool{}
	for _, c := range m.checks {
		if c.Trace || c.Underlay {
			continue
		}
		if involvedCheck[c.ID] && len(c.Group) > 0 {
			sites[c.Group[0]] = true
			if len(c.Group) > 1 {
				hosts[c.Group[0]+"\x00"+c.Group[1]] = true
			}
		}
		for _, by := range m.runnersOf(c) {
			if s := m.seriesFor(key{c.ID, by}); s != nil {
				cands = append(cands, cand{c, by, s})
			}
		}
	}
	links := map[string]nbstatus.Link{}
	for k, v := range m.links {
		links[k] = v
	}
	probes := map[string]time.Time{}
	for p, t := range m.probes {
		probes[p] = t
	}
	m.mu.Unlock()
	if len(probes) > 0 {
		ev.Probes = probes
	}

	nodeByID := map[string]*model.Node{}
	if md != nil {
		for _, n := range md.Nodes {
			nodeByID[n.ID] = n
		}
	}
	// anchors: the routing peers of the sites involved, their public addresses, the proxy front doors
	gateways := map[string]bool{}
	if md != nil {
		byPeer := map[string]string{}
		for _, n := range md.Nodes {
			if n.PeerID != "" {
				byPeer[n.PeerID] = n.ID
			}
		}
		for _, nw := range md.Networks {
			for _, r := range nw.Routers {
				gateways[r] = true
				if id, ok := byPeer[r]; ok {
					gateways[id] = true
				}
			}
		}
	}
	anchorWhy := func(c *Check) string {
		if len(c.Group) == 0 {
			return ""
		}
		switch {
		case c.Layer == LayerFront:
			return "front door"
		case !sites[c.Group[0]]:
			return ""
		case c.peer && gateways[c.Node]:
			return "site gateway"
		case strings.HasPrefix(c.ID, "pub:"):
			return "site public address"
		case len(c.Group) > 1 && hosts[c.Group[0]+"\x00"+c.Group[1]]:
			return "same host"
		}
		return ""
	}

	type scored struct {
		ce    CheckEvidence
		score float64
	}
	var picked, anchors []CheckEvidence
	var related []scored
	quiet := map[string]int{}
	groupOf := func(g []string) string {
		if len(g) > 0 {
			return g[0]
		}
		return "Internet"
	}
	for _, cd := range cands {
		c := cd.c
		ce := CheckEvidence{ID: c.ID, Name: c.Name, Kind: string(c.Kind), Target: c.Target, Port: c.Port, By: cd.by,
			Group: c.Group, Node: c.Node, Layer: c.Layer, Peer: c.peer}
		if base, _, err := cd.s.Read(from.Add(-24*time.Hour), from); err == nil {
			ce.Baseline, ce.BaseLoss = baselineOf(base)
		}
		pts, step, err := cd.s.Read(from, to)
		if err != nil || len(pts) == 0 {
			continue
		}
		for _, p := range pts {
			if p.NOK > 0 && p.Med > ce.Peak {
				ce.Peak = p.Med
			}
			ce.PeakLoss = math.Max(ce.PeakLoss, p.Loss)
			if p.NOK == 0 {
				ce.DownMin += int(step / time.Minute)
			}
		}
		ce.Peak = round1(ce.Peak)
		if c.peer {
			if l, ok := links[c.Target]; ok {
				ce.Link = &l
			}
			if n := nodeByID[c.Node]; n != nil {
				ce.PeerNow = &PeerNow{Connected: n.Connected, LoginExpired: n.LoginExpired, LastSeen: n.LastSeen, OS: n.OS, Version: n.Version}
			}
		}
		score := deviation(c, ce)
		why := anchorWhy(c)
		switch {
		case involved[ck{c.ID, cd.by}] || involvedCheck[c.ID]:
			ce.Why = "incident"
			if ev.Onset { // the whole incident, coarser
				if all, st, err := cd.s.Read(from, spanTo.Add(evAfter)); err == nil && len(all) > 0 {
					pts, step = all, st
				}
			}
			ce.Points, ce.Step = downsample(pts, step, evMaxPoints)
			picked = append(picked, ce)
		case score > 0:
			ce.Why = "also unusual"
			ce.Points, ce.Step = downsample(pts, step, evMaxPointsRel)
			related = append(related, scored{ce, score})
		case why != "":
			ce.Why = why
			ce.Points, ce.Step = downsample(pts, step, evMaxPointsRel)
			anchors = append(anchors, ce)
		default:
			quiet[groupOf(c.Group)]++
		}
	}
	sort.SliceStable(related, func(i, j int) bool { return related[i].score > related[j].score })
	if len(related) > evMaxRelated {
		for _, r := range related[evMaxRelated:] {
			quiet[groupOf(r.ce.Group)+" (also unusual, left out)"]++
		}
		related = related[:evMaxRelated]
	}
	rel := make([]CheckEvidence, len(related))
	for i, r := range related {
		rel[i] = r.ce
	}
	sort.SliceStable(anchors, func(i, j int) bool { return anchors[i].Why < anchors[j].Why })
	if len(anchors) > evMaxAnchors {
		anchors = anchors[:evMaxAnchors]
	}
	sortChecks := func(cs []CheckEvidence) {
		sort.SliceStable(cs, func(i, j int) bool {
			if a, b := strings.Join(cs[i].Group, "/"), strings.Join(cs[j].Group, "/"); a != b {
				return a < b
			}
			if cs[i].Name != cs[j].Name {
				return cs[i].Name < cs[j].Name
			}
			return cs[i].By < cs[j].By
		})
	}
	sortChecks(picked)
	sortChecks(rel)
	ev.Checks = append(append(picked, rel...), anchors...)
	for g, n := range quiet {
		ev.Quiet = append(ev.Quiet, QuietGroup{Group: g, Normal: n})
	}
	sort.Slice(ev.Quiet, func(i, j int) bool { return ev.Quiet[i].Group < ev.Quiet[j].Group })

	selected := map[string]bool{}
	for _, c := range ev.Checks {
		selected[c.ID] = true
	}
	m.mu.Lock()
	for _, e := range m.events {
		if e.Time.Before(from) || e.Time.After(to) {
			continue
		}
		ev.Events = append(ev.Events, e)
	}
	// route changes: every traceroute whose route changed inside the window, the checks picked first
	var rcs []RouteChange
	for _, c := range m.checks {
		if !c.Trace && !c.Underlay {
			continue
		}
		parent := parentCheck(c.ID)
		pc := m.checks[parent]
		for _, by := range m.runnersOf(c) {
			h := m.routeHistory(key{c.ID, by})
			for i := 1; i < len(h); i++ {
				if h[i].From.After(from) && !h[i].From.After(to) {
					name := c.Name
					if pc != nil {
						name = pc.Name
					}
					rcs = append(rcs, RouteChange{Check: parent, Name: name, By: by, Underlay: c.Underlay, At: h[i].From,
						Before: h[i-1].Route, After: h[i].Route})
				}
			}
		}
	}
	m.mu.Unlock()
	sort.SliceStable(rcs, func(i, j int) bool {
		a, b := selected[rcs[i].Check], selected[rcs[j].Check]
		if a != b {
			return a
		}
		return rcs[i].At.Before(rcs[j].At)
	})
	if len(rcs) > evMaxRoutes {
		rcs = rcs[:evMaxRoutes]
	}
	sort.SliceStable(rcs, func(i, j int) bool { return rcs[i].At.Before(rcs[j].At) })
	ev.Routes = rcs
	if len(ev.Events) > evMaxEvents { // keep the problems, then the rest, in time order
		var keep []Event
		for _, e := range ev.Events {
			if e.Problem || e.Kind == EvRoute {
				keep = append(keep, e)
			}
		}
		if len(keep) > evMaxEvents {
			keep = keep[len(keep)-evMaxEvents:]
		}
		ev.Events = keep
	}
	ev.Patterns = m.Patterns()
	return ev
}

// baselineOf: median of the period medians that had answers, and the mean loss.
func baselineOf(pts []tsdb.Point) (float64, float64) {
	var meds []float64
	var loss float64
	var n int
	for _, p := range pts {
		if p.NOK > 0 {
			meds = append(meds, p.Med)
		}
		loss += p.Loss
		n++
	}
	if n == 0 {
		return 0, 0
	}
	return round1(median(meds)), loss / float64(n)
}

// deviation scores how unusual a check was in the window (0 = normal).
func deviation(c *Check, ce CheckEvidence) float64 {
	if ce.Baseline <= 0 && ce.BaseLoss >= 0.99 {
		return 0 // never answers anyway
	}
	delta := 3.0
	switch c.Kind {
	case checks.TCP:
		delta = 5
	case checks.HTTP:
		delta = 50
	}
	var s float64
	if ce.Baseline > 0 && ce.Peak > ce.Baseline*1.6 && ce.Peak-ce.Baseline > delta {
		s = ce.Peak / ce.Baseline
	}
	if ce.PeakLoss >= 0.1 && ce.PeakLoss > ce.BaseLoss*2 {
		s = math.Max(s, 1+ce.PeakLoss*10)
	}
	if ce.DownMin > 0 && ce.BaseLoss < 0.5 {
		s = math.Max(s, 10+float64(ce.DownMin))
	}
	return s
}

// downsample merges points so at most max remain (latency weighted by answers, loss by samples).
func downsample(pts []tsdb.Point, step time.Duration, maxN int) ([]EvidencePoint, time.Duration) {
	if len(pts) == 0 {
		return nil, step
	}
	span := pts[len(pts)-1].Time.Sub(pts[0].Time) + step
	w := step
	for span/w > time.Duration(maxN) {
		switch {
		case w < 5*time.Minute:
			w = 5 * time.Minute
		case w < 15*time.Minute:
			w = 15 * time.Minute
		case w < time.Hour:
			w = time.Hour
		default:
			w *= 2
		}
	}
	var out []EvidencePoint
	var cur *EvidencePoint
	var sumMed, sumLoss float64
	var nOK, n int
	flush := func() {
		if cur == nil {
			return
		}
		if nOK > 0 {
			cur.Med = round1(sumMed / float64(nOK))
			cur.OK = true
		}
		if n > 0 {
			cur.Loss = math.Round(sumLoss/float64(n)*100) / 100
		}
		cur.Max = round1(cur.Max)
		out = append(out, *cur)
	}
	for _, p := range pts {
		b := p.Time.Truncate(w)
		if cur == nil || !cur.Time.Equal(b) {
			flush()
			cur = &EvidencePoint{Time: b}
			sumMed, sumLoss, nOK, n = 0, 0, 0, 0
		}
		if p.NOK > 0 {
			sumMed += p.Med * float64(p.NOK)
			nOK += p.NOK
			cur.Max = math.Max(cur.Max, p.Max)
		}
		sumLoss += p.Loss * float64(p.N)
		n += p.N
	}
	flush()
	return out, w
}

func round1(v float64) float64 { return math.Round(v*10) / 10 }

// AnalysisNote is the explanation attached to an incident (filled in by the analyst, if one runs).
type AnalysisNote struct {
	Job        string            `json:"job"`
	Status     string            `json:"status"` // queued | running | done | failed | expired
	Backend    string            `json:"backend,omitempty"`
	Model      string            `json:"model,omitempty"`
	Interim    bool              `json:"interim,omitempty"` // made while the incident was still open
	Incidents  int               `json:"incidents"`         // how many incidents it covers
	Waiting    string            `json:"waiting,omitempty"`
	Error      string            `json:"error,omitempty"`
	Warn       string            `json:"warn,omitempty"`
	Finished   time.Time         `json:"finished,omitzero"`
	Runtime    float64           `json:"runtime_s,omitempty"`
	Pseudo     bool              `json:"pseudonymized,omitempty"`
	Summary    string            `json:"summary,omitempty"`
	Cause      string            `json:"cause,omitempty"`
	Confidence string            `json:"confidence,omitempty"`
	Evidence   []string          `json:"evidence,omitempty"`
	NextSteps  []string          `json:"next_steps,omitempty"`
	Links      map[string]string `json:"links,omitempty"` // name in the text -> map box id
}

// CheckTargets lists the targets of every check (host names and addresses the redaction should know).
func (m *Monitor) CheckTargets() []string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	seen := map[string]bool{}
	var out []string
	for _, c := range m.checks {
		if c.Target != "" && !seen[c.Target] {
			seen[c.Target] = true
			out = append(out, c.Target)
		}
		if c.PublicName != "" && !seen[c.PublicName] {
			seen[c.PublicName] = true
			out = append(out, c.PublicName)
		}
	}
	return out
}

// ExtraCheckNames lists the names of hand-written checks (overlay extra_checks): free text the redaction
// can't derive from the map.
func (m *Monitor) ExtraCheckNames() []string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []string
	for _, c := range m.checks {
		if strings.HasPrefix(c.ID, "extra:") && !c.Trace {
			out = append(out, c.Name)
		}
	}
	return out
}
