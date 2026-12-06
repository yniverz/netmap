package monitor

import (
	"fmt"
	"maps"
	"net/netip"
	"net/url"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/yniverz/netmap/internal/checks"
)

// Mirror probes (Config.Mirror) run, besides the checks only a probe can reach, a second copy of netmap's own checks
// from another place: everything public (addresses, domains, DNS names, front door, extra checks) and the mesh pings
// to NetBird peers; the pings (and traceroutes) of LAN hosts in every site – through that site's routing peers, like
// netmap reaches the other sites (an ICMP-only policy for the probe's peer); and everything in the networks the
// probe sits in itself (it reports them: NETMAP_LOCAL_NETS of the probe), ports and service backends included. TCP
// and HTTP to other sites' LANs stay with netmap – they'd need a NetBird policy per backend. Each runner keeps its
// own history, alerts and incidents; the monitoring view switches between them and a check's detail shows how
// every runner sees it.

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// checkHost: the host a check goes to (a URL's host, else the target itself).
func checkHost(c *Check) string {
	if u, err := url.Parse(c.Target); err == nil && u.Host != "" {
		return u.Hostname()
	}
	return c.Target
}

// mirrorable: a server check a mirror probe with these local networks repeats.
func mirrorable(c *Check, local []netip.Prefix) bool {
	if c == nil || c.Runner != Server || c.Underlay {
		return false
	}
	switch c.Kind {
	case checks.HTTP, checks.DNS, checks.Ping, checks.TCP, checks.Trace, checks.Backend:
	default:
		return false
	}
	a, err := netip.ParseAddr(checkHost(c))
	if err != nil {
		return true // a host name, resolved by the probe itself
	}
	if cgnat.Contains(a) || (!a.IsPrivate() && !a.IsLoopback() && !a.IsLinkLocalUnicast()) {
		return true // public or mesh
	}
	for _, p := range local {
		if p.Contains(a) {
			return true // the probe's own LAN: everything
		}
	}
	return c.Kind == checks.Ping || c.Kind == checks.Trace // another site's LAN: through its routing peers, ICMP only
}

// probesIn: the probes sitting in the network of this address (as they reported it), sorted (takes m.mu).
func (m *Monitor) probesIn(host string) []string {
	a, err := netip.ParseAddr(host)
	if err != nil {
		return nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []string
	for p, nets := range m.probeNets {
		if _, ok := m.cfg.Probes[p]; !ok {
			continue
		}
		for _, n := range nets {
			if n.Contains(a) {
				out = append(out, p)
				break
			}
		}
	}
	sort.Strings(out)
	return out
}

// localNets: the networks a probe sits in, as it reported them (m.mu held).
func (m *Monitor) localNets(probe string) []netip.Prefix { return m.probeNets[probe] }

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
			if len(c.onlyProbes) == 0 || slices.Contains(c.onlyProbes, p) {
				rs = append(rs, p)
			}
		}
		sort.Strings(rs)
		return rs
	}
	rs := []string{Server}
	for _, p := range m.cfg.Mirror {
		if m.isMirror(p) && mirrorable(c, m.localNets(p)) {
			rs = append(rs, p)
		}
	}
	return rs
}

// acceptsFrom: may this probe report results for the check?
func (m *Monitor) acceptsFrom(c *Check, probe string) bool {
	if c == nil {
		return false
	}
	return (c.Runner == Probe && (len(c.onlyProbes) == 0 || slices.Contains(c.onlyProbes, probe))) || (m.isMirror(probe) && mirrorable(c, m.localNets(probe)))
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

// probeNames lists the configured probes, sorted.
func (m *Monitor) probeNames() []string {
	return slices.Sorted(maps.Keys(m.cfg.Probes))
}
