package monitor

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/yniverz/netmap/internal/checks"
)

// Mirror probes (Config.Mirror) run, besides the checks only a probe can reach, a second copy of everything
// that makes sense from another place: public addresses, domains, DNS names, the front door, extra checks with
// public targets and the mesh pings to NetBird peers – not LAN hosts or service backends (from outside those
// only go through a routing peer and would need broad access). Each runner keeps its own history, alerts and
// incidents; the monitoring view switches between them and a check's detail shows how every runner sees it.

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// mirrorable: a server check a mirror probe repeats.
func mirrorable(c *Check) bool {
	if c == nil || c.Runner != Server || c.Underlay || c.Layer == LayerBackend {
		return false
	}
	switch c.Kind {
	case checks.HTTP, checks.DNS:
		return true // a URL or name, resolved by the probe itself
	case checks.Ping, checks.TCP, checks.Trace:
	default:
		return false
	}
	a, err := netip.ParseAddr(c.Target)
	if err != nil {
		return true // a host name
	}
	return cgnat.Contains(a) || (!a.IsPrivate() && !a.IsLoopback() && !a.IsLinkLocalUnicast())
}

func (m *Monitor) isMirror(probe string) bool {
	for _, p := range m.cfg.Mirror {
		if p == probe {
			_, ok := m.cfg.Probes[p]
			return ok
		}
	}
	return false
}

// runnersOf lists who measures a check: the server, every probe for probe checks, plus mirror probes.
func (m *Monitor) runnersOf(c *Check) []string {
	if c.Runner == Probe {
		rs := make([]string, 0, len(m.cfg.Probes))
		for p := range m.cfg.Probes {
			rs = append(rs, p)
		}
		sort.Strings(rs)
		return rs
	}
	rs := []string{Server}
	if mirrorable(c) {
		for _, p := range m.cfg.Mirror {
			if m.isMirror(p) {
				rs = append(rs, p)
			}
		}
	}
	return rs
}

// acceptsFrom: may this probe report results for the check?
func (m *Monitor) acceptsFrom(c *Check, probe string) bool {
	if c == nil {
		return false
	}
	return c.Runner == Probe || (m.isMirror(probe) && mirrorable(c))
}

// slotFor: when a mirror probe runs a server check – half an interval after the server's own run, so two
// bursts never hit a target at once (routers often answer only ~1 ping per second to their own address).
// Returned as 1 + the second within the interval (the probe runs when unix time % interval == slot-1).
func (m *Monitor) slotFor(c *Check, now time.Time) int {
	iv := int64(c.Interval)
	if iv <= 0 {
		iv = 60
	}
	next := m.nextRun[c.ID]
	if next.IsZero() {
		next = now
	}
	return int((next.Unix()+iv/2)%iv) + 1
}

// otherRunners describes how the other runners of a check see it right now (m.mu held): "failing" (a failed
// last check or down), "ok", or "unknown". Nil when nobody else measures it.
func (m *Monitor) otherRunners(c *Check, by string, now time.Time) map[string]string {
	rs := m.runnersOf(c)
	if len(rs) < 2 {
		return nil
	}
	out := map[string]string{}
	for _, r := range rs {
		if r == by {
			continue
		}
		a := m.alerts[key{c.ID, r}]
		last, ok := m.last[key{c.ID, r}]
		switch {
		case !ok || now.Sub(last.Time) > time.Duration(3*c.Interval+30)*time.Second:
			out[r] = "unknown"
		case a != nil && (a.Down || a.Fails > 0) || last.Received == 0:
			out[r] = "failing"
		default:
			out[r] = "ok"
		}
	}
	return out
}

// reportedByOther: another runner's notified event already told that this runner sees the same – a down
// from netmap that said "the probe sees it too" makes the probe's own down no news (m.mu held).
func (m *Monitor) reportedByOther(e Event, now time.Time) bool {
	want := map[string]string{EvDown: "failing", EvUp: "ok"}[e.Kind]
	if want == "" {
		return false
	}
	for i := len(m.events) - 1; i >= 0; i-- {
		p := m.events[i]
		if now.Sub(p.Time) > 20*time.Minute {
			break
		}
		if p.Check == e.Check && p.By != e.By && p.Kind == e.Kind && p.Notified && p.Others[e.By] == want {
			return true
		}
	}
	return false
}

// runnerName is how a runner is called in messages and the UI.
func runnerName(r string) string {
	if r == Server || r == "" || r == "netbird" {
		return "netmap"
	}
	return r
}

// othersText adds to an alert line how the other runners see the check: "also seen from fra-probe",
// "fra-probe still reaches it".
func othersText(e Event) string {
	if len(e.Others) == 0 {
		return ""
	}
	var same, diff []string
	for r, s := range e.Others {
		switch {
		case e.Kind == EvDown && s == "failing", e.Kind == EvUp && s == "ok":
			same = append(same, runnerName(r))
		case e.Kind == EvDown && s == "ok", e.Kind == EvUp && s == "failing":
			diff = append(diff, runnerName(r))
		}
	}
	sort.Strings(same)
	sort.Strings(diff)
	var parts []string
	if len(same) > 0 {
		if e.Kind == EvDown {
			parts = append(parts, "also seen from "+strings.Join(same, ", "))
		} else {
			parts = append(parts, strings.Join(same, ", ")+" sees it up too")
		}
	}
	if len(diff) > 0 {
		if e.Kind == EvDown {
			parts = append(parts, strings.Join(diff, ", ")+" still reaches it")
		} else {
			parts = append(parts, strings.Join(diff, ", ")+" still sees it down")
		}
	}
	if len(parts) == 0 {
		return ""
	}
	return " – " + strings.Join(parts, "; ")
}

// probeCheck is the pseudo check of a probe's own health (its incidents: "stopped reporting").
const probeCheck = "probe:"

// probeLostAfter: a probe silent this long is reported (it sends results every 15 s).
const probeLostAfter = 10 * time.Minute

// watchProbes reports probes that stopped (and resumed) sending results (m.mu held).
func (m *Monitor) watchProbes(now time.Time) {
	if m.probeLost == nil {
		m.probeLost = map[string]bool{}
	}
	names := make([]string, 0, len(m.cfg.Probes))
	for p := range m.cfg.Probes {
		names = append(names, p)
	}
	sort.Strings(names)
	for _, p := range names {
		seen, ok := m.probes[p]
		if !ok {
			continue // never seen since the start: nothing to compare with
		}
		lost := now.Sub(seen) > probeLostAfter
		if lost == m.probeLost[p] {
			continue
		}
		m.probeLost[p] = lost
		e := Event{Check: probeCheck + p, By: p, Name: "probe " + p}
		if lost {
			e.Kind, e.Problem, e.Time = EvDown, true, seen
			e.Message = fmt.Sprintf("probe %s stopped reporting (last results %s)", p, seen.UTC().Format("15:04 UTC"))
		} else {
			e.Kind, e.Time = EvUp, now
			e.Message = fmt.Sprintf("probe %s is reporting again", p)
		}
		m.appendEvent(e)
	}
}
