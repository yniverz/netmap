package monitor

import (
	"fmt"
	"math"
	"sort"
	"time"

	"github.com/yniverz/netmap/internal/checks"
	"github.com/yniverz/netmap/internal/tsdb"
)

// Anomaly detection: every 5 minutes each check's last 5-minute window is compared with
//   - its own last 24 hours (without the last hour), and
//   - the same time of day on the previous 7 days (once there are at least 3 such days),
//
// for two signals: the median ("shift": the latency level moved) and the spread above the median
// ("jitter": the smoke got thicker). Unusual means above median + k·MAD of the baseline (robust, so
// a few earlier spikes don't widen it) and above an absolute floor. Only what is unusual against
// both baselines counts – something that happens every day at 07:00 is normal at 07:00. Three
// unusual windows in a row open an incident, two normal ones close it.

const (
	anomStep    = 5 * time.Minute
	anomOpenN   = 3
	anomCloseN  = 2
	todMinDays  = 3
	recentRange = 24 * time.Hour
	recentSkip  = time.Hour
)

// Signals.
const (
	SigShift  = "shift"  // the median moved
	SigJitter = "jitter" // the spread above the median grew
)

type sigState struct {
	n, ok int
	open  bool
	raw   bool // unusual against the recent baseline alone (patterns watch this)
}

type anomState struct {
	sig map[string]*sigState
}

func (a *anomState) get(sig string) *sigState {
	if a.sig == nil {
		a.sig = map[string]*sigState{}
	}
	s := a.sig[sig]
	if s == nil {
		s = &sigState{}
		a.sig[sig] = s
	}
	return s
}

func anomalyK(s *Settings) float64 {
	switch s.AnomalySensitivity {
	case "off":
		return 0
	case "low":
		return 8
	case "high":
		return 4.5
	}
	return 6
}

// floor is the smallest change that may count, per check kind and signal (ms): base is the signal's normal
// value, level the check's normal latency. Statistics alone would flag a few slow echoes on a very steady
// line (a 5 ms path with 0.2 ms of usual spread); the floors keep it to what is worth a look – a latency
// move of at least 1 ms (30 %), extra spread of at least 3 ms (TCP 5, HTTPS 50) and half the latency.
func floor(kind, sig string, base, level float64) float64 {
	switch kind {
	case checks.HTTP:
		if sig == SigShift {
			return math.Max(30, 0.3*base)
		}
		return math.Max(50, math.Max(base, 0.5*level))
	case checks.TCP:
		if sig == SigShift {
			return math.Max(1, 0.3*base)
		}
		return math.Max(5, math.Max(base, 0.5*level))
	}
	if sig == SigShift {
		return math.Max(1, 0.3*base)
	}
	return math.Max(3, math.Max(base, 0.5*level))
}

// robust returns the median and the MAD scaled to a standard deviation.
func robust(v []float64) (med, sd float64) {
	if len(v) == 0 {
		return 0, 0
	}
	s := append([]float64(nil), v...)
	sort.Float64s(s)
	med = s[len(s)/2]
	d := make([]float64, len(s))
	for i, x := range s {
		d[i] = math.Abs(x - med)
	}
	sort.Float64s(d)
	return med, d[len(d)/2] * 1.4826
}

// unusual compares v with a baseline sample.
func unusual(v float64, base []float64, k float64, kind, sig string, level float64) (bool, float64) {
	if len(base) < 6 {
		return false, 0
	}
	med, sd := robust(base)
	return v > med+math.Max(k*sd, floor(kind, sig, med, level)), med
}

func sigValue(p tsdb.Point, sig string) float64 {
	if sig == SigShift {
		return p.Med
	}
	return math.Max(0, p.Max-p.Med)
}

type anomInput struct {
	k     key
	c     *Check
	s     *tsdb.Series
	noAnm bool
}

type anomResult struct {
	in      anomInput
	bucket  time.Time
	valid   bool
	val     map[string]float64
	normal  map[string]float64
	raw     map[string]bool
	unusual map[string]bool
}

// anomalyTick runs the detector for the 5-minute window that ended last before now.
func (m *Monitor) anomalyTick(now time.Time) {
	bucket := now.Truncate(anomStep).Add(-anomStep)
	m.mu.Lock()
	k := anomalyK(m.settings)
	since := m.settings.BaselineSince
	var ins []anomInput
	for kk, s := range m.series {
		c := m.checks[kk.check]
		if !anomalyEligible(c) || (c.Runner == Server && kk.runner != Server) {
			continue // a mirror probe's copy: its down/latency/loss alerts are enough, no second "checks at once"
		}
		if c.peer && !c.online {
			continue
		}
		if a := m.alerts[kk]; a != nil && a.Down {
			continue
		}
		cs := m.settings.Checks[c.ID]
		ins = append(ins, anomInput{k: kk, c: c, s: s, noAnm: cs != nil && cs.NoAnomaly})
	}
	m.mu.Unlock()

	var res []anomResult
	for _, in := range ins {
		r := anomResult{in: in, bucket: bucket, val: map[string]float64{}, normal: map[string]float64{}, raw: map[string]bool{}, unusual: map[string]bool{}}
		pts, _, err := in.s.Read(bucket.Add(-8*24*time.Hour-30*time.Minute), bucket.Add(anomStep))
		if err != nil {
			continue
		}
		var cur *tsdb.Point
		var recent []tsdb.Point
		tod := map[int][]tsdb.Point{}
		for i := range pts {
			p := pts[i]
			if p.NOK == 0 {
				continue
			}
			if p.Time.Before(since) && !p.Time.Equal(bucket) {
				continue // from before the normal level was restarted
			}
			switch {
			case p.Time.Equal(bucket):
				cur = &pts[i]
			case !p.Time.Before(bucket.Add(-recentRange)) && p.Time.Before(bucket.Add(-recentSkip)):
				recent = append(recent, p)
			}
			for d := 1; d <= 7; d++ {
				c := bucket.Add(-time.Duration(d) * 24 * time.Hour)
				if !p.Time.Before(c.Add(-15*time.Minute)) && !p.Time.After(c.Add(15*time.Minute)) {
					tod[d] = append(tod[d], p)
				}
			}
		}
		if cur == nil {
			res = append(res, r) // no data in this window: counts as nothing unusual
			continue
		}
		r.valid = true
		// per-minute values of this window: jitter must show in several minutes, not one stray echo
		minutes, step, _ := in.s.Read(bucket, bucket.Add(anomStep-time.Second))
		var meds []float64
		for _, p := range recent {
			meds = append(meds, p.Med)
		}
		level, _ := robust(meds) // the check's normal latency (jitter floors scale with it)
		for _, sig := range []string{SigShift, SigJitter} {
			v := sigValue(*cur, sig)
			if sig == SigShift && step == time.Minute {
				if mm := minuteMedian(minutes); mm > 0 {
					v = mm // the window's typical minute: one bad minute doesn't move it (the 5-min value is a mean)
				}
			}
			r.val[sig] = v
			var rb []float64
			for _, p := range recent {
				rb = append(rb, sigValue(p, sig))
			}
			raw, nrm := unusual(v, rb, math.Max(k, 4.5), in.c.Kind, sig, level)
			if raw && sig == SigJitter && step == time.Minute && !spreadInMinutes(minutes, nrm+floor(in.c.Kind, sig, nrm, level), jitterMinMinutes) {
				raw = false // the window's spread comes from one or two stray echoes only
			}
			r.raw[sig] = raw
			r.normal[sig] = nrm
			if k == 0 || !raw {
				continue
			}
			if len(tod) >= todMinDays {
				var tb []float64
				for _, ps := range tod {
					for _, p := range ps {
						tb = append(tb, sigValue(p, sig))
					}
				}
				u, tn := unusual(v, tb, k, in.c.Kind, sig, level)
				if !u {
					continue // usual for this time of day
				}
				r.normal[sig] = tn
			} else if u, _ := unusual(v, rb, k, in.c.Kind, sig, level); !u {
				continue
			}
			r.unusual[sig] = true
		}
		res = append(res, r)
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.anom == nil {
		m.anom = map[key]*anomState{}
	}
	for _, r := range res {
		st := m.anom[r.in.k]
		if st == nil {
			st = &anomState{}
			m.anom[r.in.k] = st
		}
		for _, sig := range []string{SigShift, SigJitter} {
			s := st.get(sig)
			s.raw = r.valid && r.raw[sig]
			bad := r.valid && r.unusual[sig] && !r.in.noAnm && !m.patternCovers(r.in.k, sig, bucket)
			if bad {
				s.n++
				s.ok = 0
				if !s.open && s.n >= anomOpenN {
					s.open = true
					// stamped with the start of the first unusual window, not the moment it was noticed
					m.appendEvent(Event{Time: bucket.Add(-time.Duration(s.n-1) * anomStep).UTC(), Check: r.in.c.ID, By: r.in.k.runner, Name: r.in.c.Name,
						Kind: sigEvent(sig, true), Problem: true, Message: anomMessage(r.in.c, sig, r.val[sig], r.normal[sig], true)})
					m.stateDirty = true
				}
				continue
			}
			s.n = 0
			s.ok++
			if s.open && s.ok >= anomCloseN {
				s.open = false
				end := bucket.Add(-time.Duration(s.ok-1) * anomStep) // the end of the last unusual window
				m.appendEvent(Event{Time: end.UTC(), Check: r.in.c.ID, By: r.in.k.runner, Name: r.in.c.Name,
					Kind: sigEvent(sig, false), Message: anomMessage(r.in.c, sig, r.val[sig], r.normal[sig], false)})
				m.stateDirty = true
				m.learnFrom(r.in.k, r.in.c, sig, end)
			}
		}
	}
	m.groupTick(res, bucket)
	m.trackPatterns(bucket, now)
}

// minuteMedian is the median of a window's minute medians (0 with fewer than 3 minutes).
func minuteMedian(pts []tsdb.Point) float64 {
	var v []float64
	for _, p := range pts {
		if p.NOK > 0 {
			v = append(v, p.Med)
		}
	}
	if len(v) < 3 {
		return 0
	}
	sort.Float64s(v)
	return v[len(v)/2]
}

// jitterMinMinutes is how many of a window's 5 minutes must have slow echoes for "unusual jitter".
const jitterMinMinutes = 3

// spreadInMinutes counts minutes whose slowest echo is more than limit above their median.
func spreadInMinutes(pts []tsdb.Point, limit float64, need int) bool {
	n := 0
	for _, p := range pts {
		if p.NOK > 0 && p.Max-p.Med > limit {
			n++
		}
	}
	return n >= need
}

func sigEvent(sig string, open bool) string {
	switch {
	case sig == SigShift && open:
		return EvShift
	case sig == SigShift:
		return EvShiftOK
	case open:
		return EvJitter
	}
	return EvJitterOK
}

func anomMessage(c *Check, sig string, v, normal float64, open bool) string {
	if sig == SigShift {
		if open {
			return fmt.Sprintf("%s: latency level unusual – %s (normally %s at this time)", c.Name, fmtMs(v), fmtMs(normal))
		}
		return fmt.Sprintf("%s: latency level back to normal (%s)", c.Name, fmtMs(v))
	}
	if open {
		return fmt.Sprintf("%s: unusual jitter – echoes up to %s above the median (normally %s)", c.Name, fmtMs(v), fmtMs(normal))
	}
	return fmt.Sprintf("%s: jitter back to normal", c.Name)
}

// anomalyLoop runs the detector shortly after each 5-minute boundary.
func (m *Monitor) anomalyLoop(stop <-chan struct{}) {
	for {
		next := time.Now().Truncate(anomStep).Add(anomStep + 20*time.Second) // let the last results of the window land
		select {
		case <-stop:
			return
		case <-time.After(time.Until(next)):
		}
		m.anomalyTick(time.Now())
	}
}

// restoreAnomalies rebuilds which anomalies are open from the event log, so a restart neither drops
// an ongoing incident nor opens (and notifies) it a second time (called from New).
func (m *Monitor) restoreAnomalies() {
	for _, e := range m.events {
		var sig string
		var open bool
		switch e.Kind {
		case EvShift, EvJitter:
			sig, open = map[string]string{EvShift: SigShift, EvJitter: SigJitter}[e.Kind], true
		case EvShiftOK:
			sig = SigShift
		case EvJitterOK:
			sig = SigJitter
		case EvGroup:
			m.group = groupState{open: true, since: e.Time.Add(-anomStep), peak: len(e.Members)}
			m.group.add(e.Members)
			continue
		case EvGroupOK:
			m.group.open = false
			continue
		case EvCleared:
			if st := m.anom[key{e.Check, e.By}]; st != nil {
				for _, x := range st.sig {
					x.open, x.n = false, 0
				}
			}
			continue
		default:
			continue
		}
		k := key{e.Check, e.By}
		st := m.anom[k]
		if st == nil {
			st = &anomState{}
			m.anom[k] = st
		}
		x := st.get(sig)
		x.open = open
		x.n = 0
		if open {
			x.n = anomOpenN
		}
	}
}

// anomalyEligible: checks whose latency level and spread are worth watching. Not traceroutes, and not the
// slow end-to-end service checks (one request every 2 minutes is no latency signal – after a restart they
// all run within a minute on cold connections; the front door and the backends cover latency every minute).
func anomalyEligible(c *Check) bool {
	if c == nil || c.Trace || c.Layer == LayerService {
		return false
	}
	return c.Kind == checks.Ping || c.Kind == checks.TCP || c.Kind == checks.HTTP
}
