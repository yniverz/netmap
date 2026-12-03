package monitor

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// Group incidents: several checks unusual in the same 5-minute window point at one shared cause (a full
// uplink, a failing line, a busy router) even when it is too short for the per-check rule (15 min).
// From GroupMin checks in one window on, one incident opens at once; it lists all checks that join while
// it lasts, names the sites and the hop their routes share, and closes after two windows with fewer
// than half as many.

const groupCheck = "group:all" // the incidents' check id

// GroupMember is one check in a group incident.
type GroupMember struct {
	Check string `json:"check"`
	By    string `json:"by"`
	Name  string `json:"name"`
	Kind  string `json:"kind"` // shift | jitter
	// From/To: when this check itself was unusual (its own part of the group incident)
	From time.Time `json:"from,omitzero"`
	To   time.Time `json:"to,omitzero"`
}

type groupState struct {
	open    bool
	okN     int
	since   time.Time
	peak    int
	members map[key]GroupMember
	order   []key
}

func (g *groupState) add(ms []GroupMember) {
	if g.members == nil {
		g.members = map[key]GroupMember{}
	}
	for _, mb := range ms {
		k := key{mb.Check, mb.By}
		old, ok := g.members[k]
		if !ok {
			g.order = append(g.order, k)
		} else if !old.From.IsZero() && (mb.From.IsZero() || old.From.Before(mb.From)) {
			mb.From = old.From // keep when it started
		}
		g.members[k] = mb
	}
}

func (g *groupState) list() []GroupMember {
	out := make([]GroupMember, 0, len(g.order))
	for _, k := range g.order {
		out = append(out, g.members[k])
	}
	return out
}

// groupTick looks at one detector window (m.mu held).
func (m *Monitor) groupTick(res []anomResult, bucket time.Time) {
	min := m.settings.GroupMin
	if min < 2 || anomalyK(m.settings) == 0 {
		return
	}
	var cur []GroupMember
	for _, r := range res {
		if !r.valid || r.in.noAnm {
			continue
		}
		for _, sig := range []string{SigShift, SigJitter} {
			if r.unusual[sig] && !m.patternCovers(r.in.k, sig, bucket) {
				cur = append(cur, GroupMember{Check: r.in.c.ID, By: r.in.k.runner, Name: r.in.c.Name, Kind: sigEvent(sig, true),
					From: bucket.UTC(), To: bucket.Add(anomStep).UTC()})
				break
			}
		}
	}
	g := &m.group
	at := bucket.UTC() // stamped with the start of the window in which it happened
	if !g.open {
		if len(cur) < min {
			return
		}
		*g = groupState{open: true, since: bucket, peak: len(cur)}
		g.add(cur)
		m.appendEvent(Event{Time: at, Check: groupCheck, By: Server, Name: fmt.Sprintf("%d checks at once", len(cur)),
			Kind: EvGroup, Problem: true, Message: m.groupMessage(cur), Members: cur})
		m.stateDirty = true
		return
	}
	g.add(cur)
	if len(cur) > g.peak {
		g.peak = len(cur)
	}
	if len(cur) < max(2, (min+1)/2) {
		g.okN++
	} else {
		g.okN = 0
	}
	if g.okN >= 2 {
		all := g.list()
		g.open = false
		at = bucket.Add(-time.Duration(g.okN-1) * anomStep).UTC() // the end of the last window with enough checks
		m.appendEvent(Event{Time: at, Check: groupCheck, By: Server, Name: fmt.Sprintf("%d checks at once", len(all)),
			Kind: EvGroupOK, Message: fmt.Sprintf("%d checks back to normal after %s (at most %d at the same time)", len(all), fmtDur(at.Sub(g.since)), g.peak),
			Members: all})
		m.stateDirty = true
	}
}

// groupMessage says which sites are affected and which hop their routes share (m.mu held).
func (m *Monitor) groupMessage(ms []GroupMember) string {
	sites := map[string]int{}
	for _, mb := range ms {
		s := "other"
		if c := m.checks[mb.Check]; c != nil && len(c.Group) > 0 {
			s = c.Group[0]
		}
		sites[s]++
	}
	names := make([]string, 0, len(sites))
	for s := range sites {
		names = append(names, s)
	}
	sort.Slice(names, func(i, j int) bool {
		return sites[names[i]] > sites[names[j]] || sites[names[i]] == sites[names[j]] && names[i] < names[j]
	})
	parts := make([]string, 0, len(names))
	for _, s := range names {
		parts = append(parts, fmt.Sprintf("%s %d", s, sites[s]))
	}
	msg := fmt.Sprintf("%d checks unusual at the same time – %s", len(ms), strings.Join(parts, ", "))
	if hop := m.sharedHop(ms); hop != "" {
		msg += "; their routes share " + hop
	}
	return msg
}

// sharedHop finds the deepest hop that most traced members have in common (m.mu held).
func (m *Monitor) sharedHop(ms []GroupMember) string {
	type seen struct {
		n, ttl int
		name   string
	}
	hops := map[string]*seen{}
	traced := 0
	for _, mb := range ms {
		a := m.alerts[key{"trace:" + mb.Check, mb.By}]
		if a == nil || a.route == nil {
			continue
		}
		traced++
		once := map[string]bool{}
		for _, h := range a.route.Hops {
			if h.IP == "" || once[h.IP] {
				continue
			}
			once[h.IP] = true
			s := hops[h.IP]
			if s == nil {
				s = &seen{}
				hops[h.IP] = s
			}
			s.n++
			s.ttl = max(s.ttl, h.TTL)
			if h.Name != "" {
				s.name = h.Name
			}
		}
	}
	if traced < 2 {
		return ""
	}
	best, bestTTL := "", 0
	for ip, s := range hops {
		if s.n*10 >= traced*6 && s.ttl > bestTTL && s.ttl > 1 { // ≥ 60 % of the traced members, beyond the first hop
			best, bestTTL = ip, s.ttl
		}
	}
	if best == "" {
		return ""
	}
	label := best
	for _, c := range m.checks {
		if c.Target == best && !c.Trace {
			return fmt.Sprintf("%s (%s, hop %d)", c.Name, best, bestTTL)
		}
	}
	if s := hops[best]; s.name != "" {
		label = s.name + " (" + best + ")"
	}
	return fmt.Sprintf("%s (hop %d)", label, bestTTL)
}

// groupMembers says whether k belongs to the open group incident (m.mu held).
func (m *Monitor) inOpenGroup(check, by string) bool {
	if !m.group.open {
		return false
	}
	_, ok := m.group.members[key{check, by}]
	return ok
}
