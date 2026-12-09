package monitor

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/yniverz/netmap/internal/checks"
)

// Event is one entry of the alert log.
type Event struct {
	ID       int64         `json:"id"`
	Time     time.Time     `json:"time"`
	Check    string        `json:"check"`
	By       string        `json:"by"`
	Name     string        `json:"name"`
	Kind     string        `json:"kind"`
	Problem  bool          `json:"problem"` // true = something went wrong, false = recovered / info
	Message  string        `json:"message"`
	Notified bool          `json:"notified,omitempty"`
	Members  []GroupMember `json:"members,omitempty"` // group incidents: the checks involved
	// Others: down/up of a check several runners measure – how the others saw it at that moment
	// (runner -> failing | ok | unknown), for the message and to skip a second message that is no news
	Others map[string]string `json:"others,omitempty"`
	// Group: where the check sat on the map when this happened ([site, host]) – keeps events grouped after a check
	// was renamed or removed
	Group []string `json:"group,omitempty"`
}

// alertState is what the engine remembers per check and runner.
type alertState struct {
	Fails, OKs  int
	Down        bool
	DownSince   time.Time
	recent      []float64 // last medians (answered measurements)
	recentLoss  []float64
	LatHigh     bool
	latCount    int
	LossHigh    bool
	baseline    float64
	baselineAt  time.Time
	CertWarned  bool
	Online      *bool
	Answered    bool          // backend checks: answered netmap at least once (before that: no alerts)
	route       *checks.Route // established route
	candidate   *checks.Route
	candCount   int
	RouteChange time.Time // last confirmed change
	// when the current streak began – incidents are stamped with it, not with the moment a rule fires
	failSince, okSince, latSince time.Time
	lossTimes                    []time.Time // parallel to recentLoss
}

const maxEvents = 5000

func (m *Monitor) eventsPath() string { return filepath.Join(m.cfg.DataDir, "events.jsonl") }
func (m *Monitor) statePath() string  { return filepath.Join(m.cfg.DataDir, "alert-state.json") }

func (m *Monitor) loadEvents() {
	f, err := os.Open(m.eventsPath())
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		var e Event
		if json.Unmarshal(sc.Bytes(), &e) == nil {
			m.events = append(m.events, e)
			if e.ID > m.lastEventID {
				m.lastEventID = e.ID
			}
		}
	}
	if len(m.events) > maxEvents {
		m.events = m.events[len(m.events)-maxEvents:]
	}
	for _, e := range m.events {
		m.trackOpen(e)
	}
}

// openKey names an incident the event log has open: check, runner and incident kind.
type openKey struct{ check, by, kind string }

// trackOpen keeps m.logOpen in step with the log – the incidents the log shows as going on (m.mu held). The
// alert engine's own state can be lost (an older version, a restart without its state file, a reset when a
// peer went offline); the log then needs the closing event from the engine's next look at the check.
func (m *Monitor) trackOpen(e Event) {
	if m.logOpen == nil {
		m.logOpen = map[openKey]bool{}
	}
	if e.Kind == EvCleared {
		for _, k := range []string{EvDown, EvLatency, EvLoss} {
			delete(m.logOpen, openKey{e.Check, e.By, k})
		}
		return
	}
	if ki, ok := incidentKind[e.Kind]; ok {
		if ki.open {
			m.logOpen[openKey{e.Check, e.By, ki.kind}] = true
		} else {
			delete(m.logOpen, openKey{e.Check, e.By, ki.kind})
		}
	}
}

// appendEvent logs an event (m.mu held) and queues it for notification.
func (m *Monitor) appendEvent(e Event) {
	m.lastEventID++
	e.ID = m.lastEventID
	if e.Time.IsZero() {
		e.Time = time.Now().UTC()
	}
	if len(e.Group) == 0 {
		if c := m.checks[trimTrace(e.Check)]; c != nil {
			e.Group = c.Group
		}
	}
	e.Notified = m.shouldNotify(e)
	m.events = append(m.events, e)
	m.trackOpen(e)
	m.eventsSinceCompact++
	if m.eventsSinceCompact > maxEvents {
		m.compactEvents()
	} else if f, err := os.OpenFile(m.eventsPath(), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600); err == nil {
		b, _ := json.Marshal(e)
		f.Write(append(b, '\n'))
		f.Close()
	}
	if len(m.events) > maxEvents {
		m.events = m.events[len(m.events)-maxEvents:]
	}
	if e.Notified && m.notifier != nil {
		m.pending = append(m.pending, e)
	}
	m.cfg.Log.Info("event", "kind", e.Kind, "check", e.Check, "by", e.By, "msg", e.Message, "notify", e.Notified)
}

func (m *Monitor) compactEvents() {
	m.eventsSinceCompact = 0
	tmp := m.eventsPath() + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	w := bufio.NewWriter(f)
	for _, e := range m.events {
		b, _ := json.Marshal(e)
		w.Write(append(b, '\n'))
	}
	w.Flush()
	f.Close()
	os.Rename(tmp, m.eventsPath())
}

func (m *Monitor) shouldNotify(e Event) bool {
	s := m.settings
	if (e.Kind == EvShift || e.Kind == EvJitter) && m.inOpenGroup(e.Check, e.By) {
		return false // part of an open "checks at once" incident, which was sent already
	}
	if m.reportedByOther(e, time.Now()) {
		return false // another runner's message already said this one sees the same
	}
	if e.Problem && m.lowerLayerFailing(e.Check, e.By) {
		return false // the service's front door or backend is down: that one was reported
	}
	if e.Kind == EvUp {
		for i := len(m.events) - 1; i >= 0; i-- { // up again after a down that wasn't sent: no news either
			if p := m.events[i]; p.Check == e.Check && p.By == e.By && p.Kind == EvDown {
				if !p.Notified {
					return false
				}
				break
			}
		}
	}
	group := e.Group
	if c := m.checks[trimTrace(e.Check)]; c != nil {
		group = c.Group
	}
	if eff := s.effective(trimTrace(e.Check), group, e.By); time.Now().Before(eff.MuteUntil) {
		return false
	} else if eff.Notify != nil {
		return *eff.Notify && s.Notify[e.Kind]
	}
	return s.Notify[e.Kind]
}

// Events returns the newest events first (optionally of one check), at most limit, older than before (0 = newest).
func (m *Monitor) Events(check string, limit int, before int64) []Event {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	out := []Event{}
	for i := len(m.events) - 1; i >= 0 && len(out) < limit; i-- {
		e := m.events[i]
		if before > 0 && e.ID >= before {
			continue
		}
		if check != "" && e.Check != check {
			continue
		}
		out = append(out, e)
	}
	return out
}

// persisted part of the state (so a restart doesn't re-alert everything)
type savedState struct {
	Down       bool      `json:"down,omitempty"`
	DownSince  time.Time `json:"down_since,omitzero"`
	LatHigh    bool      `json:"lat_high,omitempty"`
	LossHigh   bool      `json:"loss_high,omitempty"`
	CertWarned bool      `json:"cert_warned,omitempty"`
	Online     *bool     `json:"online,omitempty"`
	Answered   bool      `json:"answered,omitempty"`
}

func (m *Monitor) loadState() {
	b, err := os.ReadFile(m.statePath())
	if err != nil {
		return
	}
	var saved map[string]savedState
	if json.Unmarshal(b, &saved) != nil {
		return
	}
	for k, s := range saved {
		var key key
		if n, _ := fmt.Sscanf(k, "%q %q", &key.check, &key.runner); n != 2 {
			continue
		}
		m.alerts[key] = &alertState{Down: s.Down, DownSince: s.DownSince, LatHigh: s.LatHigh, LossHigh: s.LossHigh, CertWarned: s.CertWarned, Online: s.Online, Answered: s.Answered}
	}
}

func (m *Monitor) saveState() {
	m.mu.RLock()
	saved := map[string]savedState{}
	for k, a := range m.alerts {
		if a.Down || a.LatHigh || a.LossHigh || a.CertWarned || a.Online != nil || a.Answered {
			saved[fmt.Sprintf("%q %q", k.check, k.runner)] = savedState{a.Down, a.DownSince, a.LatHigh, a.LossHigh, a.CertWarned, a.Online, a.Answered}
		}
	}
	m.mu.RUnlock()
	b, _ := json.Marshal(saved)
	tmp := m.statePath() + ".tmp"
	if os.WriteFile(tmp, b, 0o600) == nil {
		os.Rename(tmp, m.statePath())
	}
}

func median(v []float64) float64 {
	if len(v) == 0 {
		return 0
	}
	c := append([]float64(nil), v...)
	sort.Float64s(c)
	if len(c)%2 == 1 {
		return c[len(c)/2]
	}
	return (c[len(c)/2-1] + c[len(c)/2]) / 2
}

func push(v []float64, x float64, n int) []float64 {
	v = append(v, x)
	if len(v) > n {
		v = v[len(v)-n:]
	}
	return v
}

func fmtMs(v float64) string {
	if v >= 100 {
		return fmt.Sprintf("%.0f ms", v)
	}
	return fmt.Sprintf("%.1f ms", v)
}

func fmtDur(d time.Duration) string {
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%d min", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%.1f h", d.Hours())
	}
	return fmt.Sprintf("%.1f days", d.Hours()/24)
}

// baselineMinSpan is how much history a check needs before latency alerts start.
const baselineMinSpan = 3 * time.Hour

// baselineFor is the normal latency: median of the 5-min medians of the last 24 h, without the
// last 15 minutes (so an ongoing jump doesn't raise its own bar). Refreshed every 10 minutes.
func (m *Monitor) baselineFor(k key, a *alertState) float64 {
	if time.Since(a.baselineAt) < 10*time.Minute && a.baseline > 0 {
		return a.baseline
	}
	s := m.series[k]
	if s == nil {
		return a.baseline
	}
	now := time.Now()
	from := now.Add(-24 * time.Hour)
	if b := m.settings.BaselineSince; b.After(from) {
		from = b // the normal level was restarted
	}
	if !from.Before(now.Add(-15 * time.Minute)) {
		a.baseline, a.baselineAt = 0, now
		return 0
	}
	pts, _, err := s.Read(from, now.Add(-15*time.Minute))
	if err != nil {
		return a.baseline
	}
	var meds []float64
	var first, last time.Time
	for _, p := range pts {
		if p.NOK > 0 {
			meds = append(meds, p.Med)
			if first.IsZero() {
				first = p.Time
			}
			last = p.Time
		}
	}
	// only judge against a normal level that covers a few hours (a fresh check would alert on noise)
	if len(meds) >= 10 && last.Sub(first) >= baselineMinSpan {
		a.baseline = median(meds)
	}
	a.baselineAt = now
	return a.baseline
}

// evaluate updates the alert state with a new result (m.mu held) and logs events.
func (m *Monitor) evaluate(c *Check, r checks.Result) {
	k := key{r.Check, r.Runner}
	a := m.alerts[k]
	if a == nil {
		a = &alertState{}
		m.alerts[k] = a
	}
	s := m.settings
	if c.peer && !c.online {
		// NetBird says the peer is away (a laptop on the road): not an outage. Forget the counters
		// so it doesn't come back as "down" or "up"; the offline/online events cover it.
		if a.Down || a.LatHigh || a.LossHigh || m.logOpen[openKey{c.ID, r.Runner, EvDown}] || m.logOpen[openKey{c.ID, r.Runner, EvLatency}] || m.logOpen[openKey{c.ID, r.Runner, EvLoss}] {
			m.appendEvent(Event{Check: c.ID, By: r.Runner, Name: c.Name, Kind: EvCleared,
				Message: c.Name + " disconnected from NetBird – no longer checked as an outage"})
			m.stateDirty = true
		}
		a.Fails, a.OKs, a.Down, a.LatHigh, a.LossHigh = 0, 0, false, false, false
		a.recent, a.recentLoss, a.latCount = nil, nil, 0
		return
	}
	if c.Layer == LayerBackend || c.Layer == LayerPublic {
		// a backend (or public address) that has never answered netmap is most likely closed to it on purpose (a host firewall,
		// a rule NetBird doesn't show): no alerts until it answers once
		if r.Received > 0 && !a.Answered {
			a.Answered, m.stateDirty = true, true
		}
		if !a.Answered {
			a.Fails, a.OKs = 0, 0
			return
		}
	}
	// at: when it really started or ended (the first measurement of the streak), not when the rule fired
	ev := func(at time.Time, kind string, problem bool, msg string) {
		if at.IsZero() {
			at = r.Time
		}
		e := Event{Time: at.UTC(), Check: c.ID, By: r.Runner, Name: c.Name, Kind: kind, Problem: problem, Message: msg}
		if kind == EvDown || kind == EvUp {
			e.Others = m.otherRunners(c, r.Runner, time.Now())
		}
		m.appendEvent(e)
		m.stateDirty = true
	}
	if r.Received == 0 {
		a.Fails++
		a.OKs = 0
		if a.Fails == 1 {
			a.failSince = r.Time
		}
		if !a.Down && a.Fails >= downAfter(c, s) {
			a.Down, a.DownSince = true, a.failSince
			if a.DownSince.IsZero() {
				a.DownSince = r.Time
			}
			reason := r.Error
			if reason == "" {
				reason = "no answer"
			}
			ev(a.DownSince, EvDown, true, fmt.Sprintf("%s is down (%s, %d checks in a row)", c.Name, reason, a.Fails))
		}
		return
	}
	a.OKs++
	a.Fails = 0
	if a.OKs == 1 {
		a.okSince = r.Time
	}
	if a.Down && a.OKs >= s.UpAfter {
		a.Down = false
		up := a.okSince
		if up.IsZero() {
			up = r.Time
		}
		msg := fmt.Sprintf("%s is up again", c.Name)
		if !a.DownSince.IsZero() {
			msg += " after " + fmtDur(up.Sub(a.DownSince))
		}
		ev(up, EvUp, false, msg)
	}
	if !a.Down && a.OKs >= s.UpAfter && m.logOpen[openKey{c.ID, r.Runner, EvDown}] {
		ev(a.okSince, EvUp, false, fmt.Sprintf("%s is up again", c.Name))
	}
	if a.Down {
		return
	}
	// latency jump against the check's own normal level (not for checks with latency alerts switched off –
	// a laptop or phone whose latency depends on where it is)
	a.recent = push(a.recent, r.Med, 5)
	base := m.baselineFor(k, a)
	if s.effective(c.ID, c.Group, r.Runner).NoAnomaly {
		if a.LatHigh {
			ev(r.Time, EvLatencyOK, false, fmt.Sprintf("%s: latency alerts switched off for this check", c.Name))
		}
		a.LatHigh, a.latCount, base = false, 0, -1
	}
	if c.Kind == checks.DNS {
		base = -1 // a lookup's duration is no latency signal
	}
	if base <= 0 {
		a.LatHigh, a.latCount = false, 0 // no normal level (yet): nothing to compare against
	}
	if base > 0 {
		minMs := latMargin(c, s, r.Runner) // HTTPS checks get a wider margin: a web request swings far more than a ping
		limit := max(base*s.LatencyFactor, base+minMs)
		cur := median(a.recent[max(0, len(a.recent)-3):])
		if cur > limit {
			a.latCount++
			if a.latCount == 1 {
				a.latSince = r.Time
			}
			if !a.LatHigh && a.latCount >= s.LatencyMinutes {
				a.LatHigh = true
				ev(a.latSince, EvLatency, true, fmt.Sprintf("%s: latency %s (normal %s)", c.Name, fmtMs(cur), fmtMs(base)))
			}
		} else {
			a.latCount = 0
			if a.LatHigh && cur < max(base*s.LatencyFactor*0.8, base+minMs*0.8) {
				a.LatHigh = false
				ev(r.Time, EvLatencyOK, false, fmt.Sprintf("%s: latency back to %s (normal %s)", c.Name, fmtMs(cur), fmtMs(base)))
			}
		}
	}
	if !a.LatHigh && a.latCount == 0 && m.logOpen[openKey{c.ID, r.Runner, EvLatency}] { // open only in the log
		ev(r.Time, EvLatencyOK, false, fmt.Sprintf("%s: latency normal", c.Name))
	}
	// packet loss over the last 5 measurements
	if c.Kind == checks.Ping {
		a.recentLoss = push(a.recentLoss, r.Loss, 5)
		a.lossTimes = append(a.lossTimes, r.Time)
		if len(a.lossTimes) > len(a.recentLoss) {
			a.lossTimes = a.lossTimes[len(a.lossTimes)-len(a.recentLoss):]
		}
		var sum float64
		first := time.Time{} // the first lossy measurement of the window
		for i, l := range a.recentLoss {
			sum += l
			if l > 0 && first.IsZero() && i < len(a.lossTimes) {
				first = a.lossTimes[i]
			}
		}
		avg := sum / float64(len(a.recentLoss)) * 100
		if !a.LossHigh && len(a.recentLoss) >= 3 && avg >= s.LossPercent {
			a.LossHigh = true
			ev(first, EvLoss, true, fmt.Sprintf("%s: %.0f%% packet loss", c.Name, avg))
		} else if a.LossHigh && avg == 0 {
			a.LossHigh = false
			end := time.Time{} // loss-free since the oldest measurement of the window
			if len(a.lossTimes) > 0 {
				end = a.lossTimes[0]
			}
			ev(end, EvLossOK, false, fmt.Sprintf("%s: no packet loss any more", c.Name))
		} else if !a.LossHigh && avg == 0 && m.logOpen[openKey{c.ID, r.Runner, EvLoss}] { // open only in the log
			ev(r.Time, EvLossOK, false, fmt.Sprintf("%s: no packet loss any more", c.Name))
		}
	}
	// certificate expiry
	if !r.CertExpiry.IsZero() && s.CertDays > 0 {
		left := time.Until(r.CertExpiry)
		if !a.CertWarned && left < time.Duration(s.CertDays)*24*time.Hour {
			a.CertWarned = true
			ev(r.Time, EvCert, true, fmt.Sprintf("%s: certificate expires %s (in %s)", c.Name, r.CertExpiry.Format("2006-01-02"), fmtDur(left)))
		} else if a.CertWarned && left > time.Duration(s.CertDays+1)*24*time.Hour {
			a.CertWarned = false
			ev(r.Time, EvCertOK, false, fmt.Sprintf("%s: certificate renewed, now valid until %s", c.Name, r.CertExpiry.Format("2006-01-02")))
		}
	}
}

// peerOnline records NetBird's view of a peer (m.mu held).
func (m *Monitor) peerOnline(c *Check, online bool) {
	k := key{c.ID, "netbird"}
	a := m.alerts[k]
	if a == nil {
		a = &alertState{}
		m.alerts[k] = a
	}
	if a.Online != nil && *a.Online != online {
		kind, msg := EvOnline, c.Name+" is connected to NetBird again"
		if !online {
			kind, msg = EvOffline, c.Name+" disconnected from NetBird"
		}
		m.appendEvent(Event{Check: c.ID, By: "netbird", Name: c.Name, Kind: kind, Problem: !online, Message: msg})
		m.stateDirty = true
	}
	v := online
	a.Online = &v
}

// lowerLayerFailing: for an end-to-end service check (or an L4 service's port on a proxy instance), whether
// its cluster's front door or one of the service's backend checks is failing right now (m.mu held).
func (m *Monitor) lowerLayerFailing(check, by string) bool {
	c := m.checks[check]
	if c == nil || c.Layer != LayerService && c.Layer != LayerPort {
		return false
	}
	failingBy := func(id, r string) bool {
		a := m.alerts[key{id, r}]
		return a != nil && (a.Down || a.Fails > 0)
	}
	if c.front != "" && failingBy(c.front, by) {
		return true
	}
	for id, o := range m.checks {
		if o.Layer != LayerBackend || o.Service != c.Service {
			continue
		}
		// a backend only a probe in its network can reach: its result counts for everyone; so does any backend for
		// a port relay (usually measured by another checker than the backend)
		if o.Runner == Probe || c.Layer == LayerPort {
			for _, r := range m.runnersOf(o) {
				if failingBy(id, r) {
					return true
				}
			}
		} else if failingBy(id, by) {
			return true
		}
	}
	return false
}
