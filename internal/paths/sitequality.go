package paths

import (
	"math"
	"sort"
	"strings"
	"time"

	"github.com/yniverz/netmap/internal/checks"
	"github.com/yniverz/netmap/internal/tsdb"
)

// Site quality: every path that starts at a site, ends there or passes its uplink / LAN, folded into one series –
// per time slot how far the paths were above their own normal (spread across the paths + the median) and the share
// of paths that were not fine (no answer, ≥ 10 % loss, or a jump above normal by the judge's coarse rule – a single
// minute is noisier than the levels the diagnosis compares, so its fine tolerance would flag ordinary scatter). Shaped like a check's series so the
// UI draws it with the same SmokePing-style chart.

// QualityPoint is one time slot. Min/Med/Max = 10th percentile / median / 90th percentile of the paths' delay above
// normal (ms, latency paths only: ping, TCP, DNS); Loss = share of the paths not fine; N = paths with data, OK = up.
type QualityPoint struct {
	Time time.Time `json:"t"`
	Min  float64   `json:"min"`
	Med  float64   `json:"med"`
	Max  float64   `json:"max"`
	Loss float64   `json:"loss"`
	N    int       `json:"n"`
	OK   int       `json:"ok"`
}

// SiteQuality is the answer for one site, scope and range.
type SiteQuality struct {
	Step    int            `json:"step"`
	Points  []QualityPoint `json:"points"`
	Paths   int            `json:"paths"`   // paths in this scope
	Scopes  map[string]int `json:"scopes"`  // paths per scope
	Quality float64        `json:"quality"` // share of path-slots fine in the range, -1 = no data
	Now     float64        `json:"now"`     // the same over the last 5 minutes
	// LeftOut: this site's paths are left out of the other sites' timings (rule no_quality on site:<id>);
	// Without: sites whose paths count here only for answers and loss, not for their delay
	LeftOut bool     `json:"left_out,omitempty"`
	Without []string `json:"without,omitempty"`
}

// noTimings: the site a path belongs to (starts at or passes the uplink / LAN of) when that site's delay is left
// out of other sites' quality – "" when it counts.
func noTimings(tk *Task, out map[string]bool) string {
	if out[tk.From] {
		return tk.From
	}
	for _, c := range tk.Path {
		for _, pre := range []string{"uplink:", "lan:"} {
			if x, ok := strings.CutPrefix(c, pre); ok && out[x] {
				return x
			}
		}
	}
	return ""
}

// Scopes of a site's paths.
const (
	ScopeAll    = "all"
	ScopeOut    = "out"    // from the site's probes to elsewhere
	ScopeIn     = "in"     // from other sites' probes, through the site
	ScopeInside = "inside" // from the site's probes to the site itself
)

func scopeOf(tk *Task, site string) string {
	if tk.From == site {
		if tk.To == site {
			return ScopeInside
		}
		return ScopeOut
	}
	for _, c := range tk.Path {
		if c == "uplink:"+site || c == "lan:"+site {
			return ScopeIn
		}
	}
	return ""
}

type qpath struct {
	task  *Task
	s     *tsdb.Series
	noLat bool // delay left out (a site with no_quality on the way)
}

// SiteQuality computes a site's quality series (cached for a minute per site, scope and range).
func (b *Core) SiteQuality(site, scope string, rng time.Duration, now time.Time) SiteQuality {
	key := site + "|" + scope + "|" + rng.String()
	b.sumMu.Lock()
	if c, ok := b.qcache[key]; ok && now.Sub(c.at) < time.Minute {
		b.sumMu.Unlock()
		return c.q
	}
	b.sumMu.Unlock()

	out := SiteQuality{Scopes: map[string]int{}, Quality: -1, Now: -1}
	var ps []qpath
	b.mu.Lock()
	leave := map[string]bool{} // other sites whose delay is left out here
	for t, r := range b.rules {
		if x, ok := strings.CutPrefix(t, "site:"); ok && r.NoQuality {
			if x == site {
				out.LeftOut = true
			} else {
				leave[x] = true
			}
		}
	}
	without := map[string]bool{}
	for k, tk := range b.tasks {
		if tk.Trace || tk.Kind == "report" {
			continue
		}
		if h := b.topo.Hosts[tk.Subject]; h != nil && (h.Role == RoleIntermittent || h.Off) {
			continue // may be off: says nothing about the site
		}
		sc := scopeOf(tk, site)
		if sc == "" {
			continue
		}
		out.Scopes[sc]++
		out.Scopes[ScopeAll]++
		if scope != ScopeAll && scope != sc {
			continue
		}
		s := b.seriesFor(k)
		if s == nil {
			continue
		}
		x := noTimings(tk, leave)
		if x != "" {
			without[x] = true
		}
		ps = append(ps, qpath{task: tk, s: s, noLat: x != ""})
	}
	b.mu.Unlock()
	for x := range without {
		out.Without = append(out.Without, x)
	}
	sort.Strings(out.Without)
	out.Paths = len(ps)

	from := now.Add(-rng)
	// a path's normal: the 10th percentile of its medians over the range, at least the last 36 hours (stays inside
	// the finest storage tier, which holds 48 h)
	bfrom := from
	if rng < 36*time.Hour {
		bfrom = now.Add(-36 * time.Hour)
	}
	type slot struct {
		ex          []float64
		n, ok, fine int
	}
	slots := map[int64]*slot{}
	var step time.Duration
	for _, p := range ps {
		pts, st, err := p.s.Read(from, now)
		if err != nil || len(pts) == 0 {
			continue
		}
		step = st
		lat := !p.noLat && (p.task.Spec.Kind == checks.Ping || p.task.Spec.Kind == checks.TCP || p.task.Spec.Kind == checks.DNS)
		hiF, hiA, _ := margins(p.task.Spec.Kind)
		bp := pts
		if !bfrom.Equal(from) {
			if x, _, err := p.s.Read(bfrom, now); err == nil {
				bp = x
			}
		}
		base := normalOf(bp)
		for _, pt := range pts {
			k := pt.Time.Unix()
			sl := slots[k]
			if sl == nil {
				sl = &slot{}
				slots[k] = sl
			}
			sl.n++
			if pt.NOK == 0 {
				continue
			}
			sl.ok++
			if base >= 0 && lat { // the smoke: latency paths only (HTTP scatters by tens of ms)
				sl.ex = append(sl.ex, max(0, pt.Med-base))
			}
			if (p.task.NoLoss || pt.Loss < 0.1) && (base < 0 || p.noLat || pt.Med <= base*hiF+hiA) {
				sl.fine++
			}
		}
	}
	out.Step = int(step.Seconds())
	keys := make([]int64, 0, len(slots))
	for k := range slots {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i] < keys[j] })
	var n, fine, nNow, fineNow int
	recent := now.Add(-5 * time.Minute).Unix()
	for _, k := range keys {
		sl := slots[k]
		q := QualityPoint{Time: time.Unix(k, 0).UTC(), N: sl.n, OK: sl.ok, Loss: 1 - float64(sl.fine)/float64(sl.n)}
		if len(sl.ex) > 0 {
			sort.Float64s(sl.ex)
			q.Min, q.Med, q.Max = round2(quantile(sl.ex, 0.1)), round2(quantile(sl.ex, 0.5)), round2(quantile(sl.ex, 0.9))
		}
		q.Loss = math.Round(q.Loss*1000) / 1000
		out.Points = append(out.Points, q)
		n += sl.n
		fine += sl.fine
		if k >= recent {
			nNow += sl.n
			fineNow += sl.fine
		}
	}
	if n > 0 {
		out.Quality = float64(fine) / float64(n)
	}
	if nNow > 0 {
		out.Now = float64(fineNow) / float64(nNow)
	}
	b.sumMu.Lock()
	if b.qcache == nil {
		b.qcache = map[string]qcached{}
	}
	for k, c := range b.qcache { // keep the cache small
		if now.Sub(c.at) >= time.Minute {
			delete(b.qcache, k)
		}
	}
	b.qcache[key] = qcached{q: out, at: now}
	b.sumMu.Unlock()
	return out
}

type qcached struct {
	q  SiteQuality
	at time.Time
}

// normalOf: the 10th percentile of the medians of the slots that got an answer (-1 = too few to say).
func normalOf(pts []tsdb.Point) float64 {
	var m []float64
	for _, p := range pts {
		if p.NOK > 0 {
			m = append(m, p.Med)
		}
	}
	if len(m) < 10 {
		return -1
	}
	sort.Float64s(m)
	return quantile(m, 0.1)
}

// quantile of sorted values (linear between neighbours).
func quantile(s []float64, q float64) float64 {
	if len(s) == 1 {
		return s[0]
	}
	f := q * float64(len(s)-1)
	i := int(f)
	if i >= len(s)-1 {
		return s[len(s)-1]
	}
	return s[i] + (s[i+1]-s[i])*(f-float64(i))
}

func round2(v float64) float64 { return math.Round(v*100) / 100 }
