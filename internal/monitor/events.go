package monitor

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/yniverz/netmap/internal/model"
)

// EventInfo describes incidents that belong together: they began close to each other and touch the same
// place – the site of their target (a service: the site of its backend) or the site of the probe that saw them.
// One site going away (a reconnect, a gateway restart) is one event instead of dozens of incidents.
type EventInfo struct {
	ID      string         `json:"id"`
	Title   string         `json:"title"`
	Sites   []string       `json:"sites"` // most affected first
	Start   time.Time      `json:"start"`
	End     time.Time      `json:"end,omitzero"` // zero while a member is open
	Open    bool           `json:"open"`
	Count   int            `json:"count"`
	Kinds   map[string]int `json:"kinds"`
	Runners []string       `json:"runners"`
	Worst   string         `json:"worst"`
}

const (
	eventGap      = 5 * time.Minute  // a start this close to the event's activity joins it
	eventCoreSpan = 30 * time.Minute // long incidents only pull others in around their start
)

func gatewayNodes(md *model.Model) map[string]bool {
	out := map[string]bool{}
	if md == nil {
		return out
	}
	byPeer := map[string]string{}
	for _, n := range md.Nodes {
		if n.PeerID != "" {
			byPeer[n.PeerID] = n.ID
		}
	}
	for _, nw := range md.Networks {
		for _, r := range nw.Routers {
			out[r] = true
			if id, ok := byPeer[r]; ok {
				out[id] = true
			}
		}
	}
	return out
}

// probeSites: the site each probe sits in = where most checks with a target in its own networks belong (m.mu held).
func (m *Monitor) probeSites() map[string]string {
	out := map[string]string{}
	for p, nets := range m.probeNets {
		votes := map[string]int{}
		for _, c := range m.checks {
			a, err := netip.ParseAddr(c.Target)
			if err != nil || len(c.Group) == 0 {
				continue
			}
			for _, n := range nets {
				if n.Contains(a) {
					votes[c.Group[0]]++
				}
			}
		}
		best, n := "", 0
		for s, v := range votes {
			if v > n || v == n && s < best {
				best, n = s, v
			}
		}
		if best != "" {
			out[p] = best
		}
	}
	return out
}

// groupEvents marks incidents that belong together and describes the events (m.mu held).
func (m *Monitor) groupEvents(current, past []Incident) map[string]EventInfo {
	type item struct {
		in      *Incident
		touch   map[string]bool
		core    time.Time // end of the part that pulls others in
		endTime time.Time
	}
	now := time.Now()
	psites := m.probeSites()
	svcSites := map[string][]string{} // service id -> sites of its backends
	for _, c := range m.checks {
		if c.Layer == LayerBackend && c.Service != "" && len(c.Group) > 0 {
			svcSites[c.Service] = append(svcSites[c.Service], c.Group[0])
		}
	}
	touchOf := func(check, by string, group []string) map[string]bool {
		t := map[string]bool{}
		id := trimTrace(check)
		if p, ok := strings.CutPrefix(id, probeCheck); ok { // a probe that went silent
			if s := psites[p]; s != "" {
				t["site:"+s], t["link:"+s] = true, true
			}
			t["runner:"+p] = true
		}
		if c := m.checks[id]; c != nil {
			if len(c.Group) > 0 {
				t["site:"+c.Group[0]], t["link:"+c.Group[0]] = true, true
			}
			if c.Layer == LayerService || c.Layer == LayerFront {
				t["web"] = true
			}
			for _, s := range svcSites[c.Service] {
				t["site:"+s], t["link:"+s] = true, true
			}
		} else {
			t["check:"+id] = true
			if len(group) > 0 { // renamed or removed since: where it was when it happened
				t["site:"+group[0]], t["link:"+group[0]] = true, true
			}
		}
		if _, isProbe := m.cfg.Probes[by]; isProbe {
			if s := psites[by]; s != "" {
				// the probe's own uplink is part of everything it measures: links it to that site's incidents,
				// but doesn't make the site "affected" (titles name the targets' sites)
				t["link:"+s] = true
			}
		}
		return t
	}
	var items []*item
	add := func(list []Incident) {
		for i := range list {
			in := &list[i]
			in.Event = ""
			if in.Kind == EvPattern || in.Kind == EvLearned {
				continue
			}
			it := &item{in: in, touch: map[string]bool{}}
			if in.Kind == EvGroup {
				for _, mb := range in.Members {
					for k := range touchOf(mb.Check, mb.By, nil) {
						it.touch[k] = true
					}
				}
			} else {
				it.touch = touchOf(in.Check, in.By, in.Group)
			}
			it.endTime = in.End
			if in.Open || in.End.IsZero() {
				it.endTime = now
			}
			it.core = it.endTime
			if lim := in.Start.Add(eventCoreSpan); it.core.After(lim) {
				it.core = lim
			}
			items = append(items, it)
		}
	}
	add(current)
	add(past)
	sort.SliceStable(items, func(i, j int) bool { return items[i].in.Start.Before(items[j].in.Start) })

	parent := make([]int, len(items))
	for i := range parent {
		parent[i] = i
	}
	var find func(int) int
	find = func(i int) int {
		for parent[i] != i {
			parent[i] = parent[parent[i]]
			i = parent[i]
		}
		return i
	}
	// sweep: everything that started before j and is still "active" (core end + gap) may join j
	for j := range items {
		for i := j - 1; i >= 0; i-- {
			if items[j].in.Start.Sub(items[i].in.Start) > eventCoreSpan+eventGap {
				break // sorted by start: nothing earlier can still be active
			}
			if items[j].in.Start.After(items[i].core.Add(eventGap)) {
				continue
			}
			for k := range items[j].touch {
				if !strings.HasPrefix(k, "site:") && items[i].touch[k] { // site:* only names, link:* connects
					parent[find(i)] = find(j)
					break
				}
			}
		}
	}
	groups := map[int][]*item{}
	for i, it := range items {
		r := find(i)
		groups[r] = append(groups[r], it)
	}
	events := map[string]EventInfo{}
	for _, g := range groups {
		if len(g) < 2 {
			continue
		}
		ev := EventInfo{Kinds: map[string]int{}, Start: g[0].in.Start}
		siteCount := map[string]int{}
		ownCount := map[string]int{} // what netmap itself saw fail (a probe that lost its uplink sees everything change)
		runners := map[string]bool{}
		var end time.Time
		for _, it := range g {
			in := it.in
			if in.Start.Before(ev.Start) {
				ev.Start = in.Start
			}
			if in.Open {
				ev.Open = true
			}
			if it.endTime.After(end) {
				end = it.endTime
			}
			ev.Kinds[in.Kind]++
			runners[runnerLabel(in.By)] = true
			for k := range it.touch {
				if s, ok := strings.CutPrefix(k, "site:"); ok {
					siteCount[s]++
					if in.By == Server && in.Kind != EvRoute {
						ownCount[s]++
					}
				}
			}
			if ev.Worst == "" || severity(in.Kind) > severity(ev.Worst) {
				ev.Worst = in.Kind
			}
		}
		if !ev.Open {
			ev.End = end
		}
		ev.Count = len(g)
		if len(ownCount) > 0 {
			siteCount = ownCount
		}
		for s := range siteCount {
			ev.Sites = append(ev.Sites, s)
		}
		sort.Slice(ev.Sites, func(i, j int) bool {
			if siteCount[ev.Sites[i]] != siteCount[ev.Sites[j]] {
				return siteCount[ev.Sites[i]] > siteCount[ev.Sites[j]]
			}
			return ev.Sites[i] < ev.Sites[j]
		})
		for r := range runners {
			ev.Runners = append(ev.Runners, r)
		}
		sort.Strings(ev.Runners)
		ev.Title = m.eventTitle(g[0].in, ev, func(yield func(*Incident) bool) {
			for _, it := range g {
				if !yield(it.in) {
					return
				}
			}
		}, psites)
		h := sha256.Sum256([]byte(fmt.Sprintf("%s|%d", g[0].in.ID(), ev.Start.Unix())))
		ev.ID = "ev-" + hex.EncodeToString(h[:6])
		for _, it := range g {
			it.in.Event = ev.ID
		}
		events[ev.ID] = ev
	}
	return events
}

func runnerLabel(by string) string {
	switch by {
	case Server, "":
		return "netmap"
	case "netbird":
		return "NetBird"
	}
	return "probe " + by
}

// eventTitle: "<site> unreachable" when the site's own public address, a routing peer of it or its probe went
// down; otherwise "<site>: <worst kind>" (several sites joined with " + ").
func (m *Monitor) eventTitle(first *Incident, ev EventInfo, members func(func(*Incident) bool), psites map[string]string) string {
	main := ""
	if len(ev.Sites) > 0 {
		main = ev.Sites[0]
	} else { // no known place: name it after its first real incident
		members(func(in *Incident) bool {
			if in.Kind != EvRoute {
				main = in.Name
				return false
			}
			return true
		})
		if main == "" {
			main = first.Name
		}
	}
	unreachable := false
	members(func(in *Incident) bool {
		if in.Kind != EvDown {
			return true
		}
		id := trimTrace(in.Check)
		c := m.checks[id]
		site := ""
		if c != nil && len(c.Group) > 0 {
			site = c.Group[0]
		}
		if p, ok := strings.CutPrefix(id, probeCheck); ok {
			site = psites[p]
			c = nil
			if site == main {
				unreachable = true
				return false
			}
		}
		if c != nil && site == main && (strings.HasPrefix(id, "pub:") || c.peer && m.gateways[c.Node]) && in.By == Server {
			unreachable = true
			return false
		}
		return true
	})
	label := map[string]string{EvDown: "down", EvLatency: "high latency", EvLoss: "packet loss", EvShift: "unusual latency",
		EvJitter: "unusual jitter", EvGroup: "many checks unusual", EvCert: "certificate", EvRoute: "route changes",
		EvOffline: "peers offline"}[ev.Worst]
	if label == "" {
		label = ev.Worst
	}
	switch {
	case unreachable:
		return main + " unreachable"
	case len(ev.Sites) > 1 && ev.Worst != EvRoute:
		return strings.Join(ev.Sites[:min(2, len(ev.Sites))], " + ") + ": " + label
	}
	return main + ": " + label
}
