package monitor

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/yniverz/netmap/internal/checks"
)

// RouteEntry is one known route of a check: when it was first and last seen.
type RouteEntry struct {
	From  time.Time    `json:"from"`
	Until time.Time    `json:"until"`
	Route checks.Route `json:"route"`
}

const maxRouteHistory = 200

func (m *Monitor) routePath(k key) string {
	h := sha256.Sum256([]byte(k.check + "\x00" + k.runner))
	return filepath.Join(m.cfg.DataDir, "routes", hex.EncodeToString(h[:12])+".jsonl")
}

// routeHistory loads (once) and returns the history of a key (m.mu held).
func (m *Monitor) routeHistory(k key) []RouteEntry {
	if h, ok := m.routes[k]; ok {
		return h
	}
	var h []RouteEntry
	if f, err := os.Open(m.routePath(k)); err == nil {
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 64<<10), 1<<20)
		for sc.Scan() {
			var e RouteEntry
			if json.Unmarshal(sc.Bytes(), &e) == nil {
				h = append(h, e)
			}
		}
		f.Close()
	}
	h = cleanHistory(h)
	if len(h) > maxRouteHistory {
		h = h[len(h)-maxRouteHistory:]
	}
	m.routes[k] = h
	return h
}

// cleanHistory applies Route.Normalize to stored entries (older versions kept "routes" made of an unreachable
// target answering for every TTL), drops entries that were only that, and merges neighbours that are the
// same route again.
func cleanHistory(h []RouteEntry) []RouteEntry {
	var out []RouteEntry
	for _, e := range h {
		if e.Route.Normalize() && !e.Route.Reached && len(e.Route.Hops) <= 1 {
			continue // the target wasn't reachable at all: no route to remember
		}
		if n := len(out); n > 0 && checks.SameRoute(out[n-1].Route, e.Route) {
			if e.Until.After(out[n-1].Until) {
				out[n-1].Until = e.Until
			}
			continue
		}
		out = append(out, e)
	}
	return out
}

func (m *Monitor) writeRoutes(k key, h []RouteEntry) {
	p := m.routePath(k)
	os.MkdirAll(filepath.Dir(p), 0o700)
	tmp := p + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	w := bufio.NewWriter(f)
	for _, e := range h {
		b, _ := json.Marshal(e)
		w.Write(append(b, '\n'))
	}
	w.Flush()
	f.Close()
	os.Rename(tmp, p)
}

func describeChange(old, cur checks.Route) string {
	var o, n []string
	for i := 0; i < max(len(old.Hops), len(cur.Hops)); i++ {
		var a, b checks.Hop
		if i < len(old.Hops) {
			a = old.Hops[i]
		}
		if i < len(cur.Hops) {
			b = cur.Hops[i]
		}
		if a.IP != b.IP && a.IP != "" && b.IP != "" || (a.IP == "") != (b.IP == "") && i >= min(len(old.Hops), len(cur.Hops)) {
			la, lb := hopLabel(a), hopLabel(b)
			if la == lb && a.IP != b.IP { // same router name, another interface: show the addresses
				la, lb = la+" "+a.IP, lb+" "+b.IP
			}
			o = append(o, la)
			n = append(n, lb)
		}
	}
	msg := fmt.Sprintf("%d → %d hops", len(old.Hops), len(cur.Hops))
	if len(n) > 0 {
		if len(n) > 3 {
			n, o = n[:3], o[:3]
		}
		msg += "; now via " + strings.Join(n, ", ") + " (was " + strings.Join(o, ", ") + ")"
	}
	if old.Reached && !cur.Reached {
		msg += "; target no longer reached"
	}
	return msg
}

func hopLabel(h checks.Hop) string {
	switch {
	case h.IP == "":
		return "*"
	case h.Name != "":
		return h.Name
	}
	return h.IP
}

// recordRoute takes a traceroute result: the route history only changes when a different route
// was seen RouteConfirm times in a row (load-balanced paths would flap otherwise).
func (m *Monitor) recordRoute(c *Check, r checks.Route) {
	k := key{r.Check, r.Runner}
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(r.Hops) == 0 {
		return
	}
	if pc := m.checks[strings.TrimPrefix(c.ID, "trace:")]; pc != nil && pc.peer && !pc.online {
		return // NetBird says the peer is away: there is no route to follow, only "unreachable"
	}
	a := m.alerts[k]
	if a == nil {
		a = &alertState{}
		m.alerts[k] = a
	}
	h := m.routeHistory(k)
	if a.route == nil && len(h) > 0 {
		last := h[len(h)-1].Route
		a.route = &last
	}
	switch {
	case a.route == nil:
		h = append(h, RouteEntry{From: r.Time, Until: r.Time, Route: r})
		a.route = &r
	case checks.SameRoute(*a.route, r):
		a.candidate, a.candCount = nil, 0
		if len(h) > 0 {
			h[len(h)-1].Until = r.Time
			h[len(h)-1].Route = r // newest hop names / RTTs
		}
		a.route = &r
	default:
		if a.candidate != nil && checks.SameRoute(*a.candidate, r) {
			a.candCount++
		} else {
			a.candidate, a.candCount = &r, 1
		}
		if a.candCount >= m.settings.RouteConfirm {
			old := *a.route
			from := a.candidate.Time // the first traceroute that showed the new path
			h = append(h, RouteEntry{From: from, Until: r.Time, Route: r})
			a.route, a.candidate, a.candCount, a.RouteChange = &r, nil, 0, from
			m.appendEvent(Event{Time: from.UTC(), Check: c.ID, By: r.Runner, Name: c.Name, Kind: EvRoute, Problem: true,
				Message: fmt.Sprintf("%s: route changed – %s", c.Name, describeChange(old, r))})
		}
	}
	if len(h) > maxRouteHistory {
		h = h[len(h)-maxRouteHistory:]
	}
	m.routes[k] = h
	m.writeRoutes(k, h)
}

// RouteInfo is the current route plus history of one check.
type RouteInfo struct {
	Current   *checks.Route `json:"current,omitempty"`
	Candidate *checks.Route `json:"candidate,omitempty"`
	History   []RouteEntry  `json:"history"`
}

// Route returns the route data of a ping check (its traceroute companion) for one runner.
func (m *Monitor) Route(check, by string) RouteInfo {
	k := key{"trace:" + check, by}
	m.mu.Lock()
	defer m.mu.Unlock()
	info := RouteInfo{History: append([]RouteEntry{}, m.routeHistory(k)...)}
	if a := m.alerts[k]; a != nil {
		info.Current, info.Candidate = a.route, a.candidate
	}
	if info.Current == nil && len(info.History) > 0 {
		r := info.History[len(info.History)-1].Route
		info.Current = &r
	}
	return info
}
