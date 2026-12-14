package paths

import (
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"
)

// Problem states.
const (
	Pending = "pending"
	Open    = "open"
	Closed  = "closed"
)

// Problem is one cause over time.
type Problem struct {
	ID         int64             `json:"id"`
	Kind       string            `json:"kind"` // down | loss | latency | cert
	Components []string          `json:"components"`
	Title      string            `json:"title"`
	State      string            `json:"state"`
	Explains   []string          `json:"explains"` // check|probe keys
	From       []string          `json:"from"`     // sites whose probes see it
	Detail     string            `json:"detail,omitempty"`
	Evidence   []string          `json:"evidence,omitempty"`
	Labels     map[string]string `json:"labels,omitempty"` // component -> name
	FirstSeen  time.Time         `json:"first_seen"`
	// StableSince: since when the suspect has its current components (a problem opens only once that settles)
	StableSince time.Time `json:"stable_since"`
	Opened      time.Time `json:"opened,omitzero"`
	LastSeen    time.Time `json:"last_seen"`
	Closed      time.Time `json:"closed,omitzero"`
	Silent      bool      `json:"silent,omitempty"` // shown, never notified (intermittent hosts, muted, below the limits)
	Quiet       string    `json:"quiet,omitempty"`  // why not notified when it's the notify limits (Config.NotifyLatency/QuietLoss)
	Notified    bool      `json:"notified,omitempty"`
	NotifiedAt  time.Time `json:"notified_at,omitzero"`
	Peak        float64   `json:"peak,omitempty"` // loss % or extra ms at its worst
	// Held: extra ms (loss %) it kept for HeldFor at its worst – what the notify limits compare, so a single
	// spike (an HTTP check hanging for seconds) doesn't count
	Held float64 `json:"held,omitempty"`
	// Outcome when closed: "resolved", "new normal" (a latency shift that stayed and became the normal level) or
	// "merged" (part of a bigger cause)
	Outcome string `json:"outcome,omitempty"`
	// Routes: route changes on its paths around its start (also at the top of Evidence)
	Routes []string `json:"routes,omitempty"`
	// StartBase: each failing path's normal level when it joined the problem (a "new normal" is told by it)
	StartBase map[string]float64 `json:"start_base,omitempty"`
	openAfter time.Duration
	sentComps []string
	levels    []level // recent sizes, for Held
}

// HeldFor: how long a size has to last before it counts for the notify limits.
const HeldFor = 5 * time.Minute

type level struct {
	t time.Time
	v float64
}

// hold records this round's size and returns the largest size that lasted HeldFor up to now (0 while the problem
// is younger than that): the smallest size within the last HeldFor.
func (p *Problem) hold(now time.Time, v float64) float64 {
	p.levels = append(p.levels, level{now, v})
	start := now.Add(-HeldFor)
	// keep the last level at or before the window start: it covers the window from its beginning
	i := 0
	for i+1 < len(p.levels) && !p.levels[i+1].t.After(start) {
		i++
	}
	p.levels = p.levels[i:]
	if p.levels[0].t.After(start) {
		return 0
	}
	low := p.levels[0].v
	for _, l := range p.levels[1:] {
		low = min(low, l.v)
	}
	return low
}

// Labeler names components for people.
type Labeler struct{ T *Topology }

func (l Labeler) site(id string) string {
	if s := l.T.Site(id); s != nil {
		return s.Label
	}
	if h := l.T.Hosts[id]; h != nil {
		return h.Label
	}
	return id
}

// Label is a component's name.
func (l Labeler) Label(c string) string {
	kind, rest, _ := strings.Cut(c, ":")
	switch kind {
	case "probe":
		return "probe " + rest
	case "lan":
		return l.site(rest) + " LAN"
	case "uplink":
		return l.site(rest) + " uplink"
	case "route":
		a, b, _ := strings.Cut(rest, "~")
		return "internet path " + l.site(a) + " ↔ " + l.site(b)
	case "mesh":
		a, b, _ := strings.Cut(rest, "~")
		return "NetBird tunnel " + l.site(a) + " ↔ " + l.site(b)
	case "gw":
		return l.site(rest) + " gateways (routing into the LAN)"
	case "box":
		if h := l.T.Hosts[rest]; h != nil {
			return h.Label
		}
		return rest
	case "proxy":
		return "reverse proxy " + rest
	case "auth":
		return "NetBird SSO sign-in (" + rest + ")"
	case "backend":
		i := strings.LastIndex(rest, ":")
		if h := l.T.HostByAddr(rest[:max(i, 0)]); h != nil {
			return h.Label + " :" + rest[i+1:]
		}
		return rest
	case "svc":
		return rest
	case "anchor":
		return "internet host " + rest
	case "isp":
		return l.site(rest) + " provider's first router"
	case "entry":
		if h := l.T.Hosts[rest]; h != nil {
			return h.Label + " :443"
		}
		return rest + " :443"
	case "x":
		return strings.TrimPrefix(rest, "dns:")
	case "check":
		return rest
	}
	return c
}

// titleOf builds a title from labels already worked out (components without one use their id).
func titleOf(kind string, comps []string, labels map[string]string, detail string) string {
	names := make([]string, 0, len(comps))
	for _, c := range comps {
		if n, ok := labels[c]; ok {
			names = append(names, n)
		} else {
			names = append(names, c)
		}
	}
	return titleNames(kind, names, detail)
}

// Title of a suspect: "Karlsruhe uplink down", "Packet loss: A ↔ B", alternatives joined with "or".
func (l Labeler) Title(kind string, comps []string, detail string) string {
	names := make([]string, 0, len(comps))
	for _, c := range comps {
		names = append(names, l.Label(c))
	}
	return titleNames(kind, names, detail)
}

func titleNames(kind string, names []string, detail string) string {
	if len(names) > 3 {
		names = append(names[:3:3], fmt.Sprintf("%d more", len(names)-3))
	}
	what := strings.Join(names, " or ")
	switch kind {
	case PDown:
		return what + " down"
	case PLoss:
		return "Packet loss: " + what + detail
	case PLatency:
		return "Slow: " + what + detail
	case "cert":
		return "Certificate expires soon: " + what + detail
	}
	return what
}

// openAfter: how long a suspect must persist before it is a problem.
func openAfter(kind string, comps []string, tasks map[string]*Task, explains []string) time.Duration {
	d := 3 * time.Minute
	if kind == PLoss || kind == PLatency {
		d = 10 * time.Minute
	}
	if kind == "cert" {
		return 0
	}
	if len(comps) == 1 && strings.HasPrefix(comps[0], "check:") || allTail(comps, "x:") {
		d = max(d, 3*time.Minute)
		for _, k := range explains {
			if tk := tasks[k]; tk != nil && time.Duration(tk.OpenAfter)*time.Minute > d {
				d = time.Duration(tk.OpenAfter) * time.Minute
			}
		}
	}
	return d
}

func allTail(comps []string, prefix string) bool {
	for _, c := range comps {
		if !strings.HasPrefix(c, prefix) {
			return false
		}
	}
	return len(comps) > 0
}

// matches: a suspect continues a problem (same kind, and a shared component or mostly the same paths).
func (p *Problem) matches(s Suspect) bool {
	if p.Kind != s.Kind {
		return false
	}
	if overlaps(p.Components, s.Components) {
		return true
	}
	n := 0
	for _, k := range s.Explains {
		if slices.Contains(p.Explains, k) {
			n++
		}
	}
	return n > 0 && n*2 >= len(p.Explains)
}

func sitesOf(keys []string, tasks map[string]*Task, l Labeler) []string {
	set := map[string]bool{}
	for _, k := range keys {
		if tk := tasks[k]; tk != nil {
			set[l.site(tk.From)] = true
		}
	}
	out := make([]string, 0, len(set))
	for s := range set {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

// silent: problems only about hosts that may be off (or clients) are shown but not notified.
func silentFor(comps []string, t *Topology, tasks map[string]*Task, explains []string) bool {
	for _, c := range comps {
		id := ""
		switch {
		case strings.HasPrefix(c, "box:"):
			id = c[4:]
		case strings.HasPrefix(c, "check:"):
			for _, k := range explains {
				if tk := tasks[k]; tk != nil && tk.Kind == KLocal {
					id = tk.Subject
				}
			}
		}
		h := t.Hosts[id]
		if h == nil || h.Role == RoleInfra {
			return false
		}
	}
	return len(comps) > 0
}
