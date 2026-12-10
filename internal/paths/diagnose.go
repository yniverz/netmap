package paths

import (
	"slices"
	"sort"
	"strings"
)

// Problem kinds.
const (
	PDown    = "down"
	PLoss    = "loss"
	PLatency = "latency"
)

// Evidence is one judged path, as the diagnosis sees it.
type Evidence struct {
	Key     string
	Path    []string
	Verdict Verdict
}

// Suspect is one cause the diagnosis found: components that explain a set of failing paths (several when
// nothing measured can tell them apart).
type Suspect struct {
	Kind        string   `json:"kind"`
	Components  []string `json:"components"`
	Explains    []string `json:"explains"`              // keys of the failing paths it explains
	Unexplained bool     `json:"unexplained,omitempty"` // no component fits: the check itself
}

// Diagnose finds, per kind, the fewest components that explain every failing path without touching a path
// that is fine. For latency a fine path rules a component out only for slow paths whose shift it could have
// seen (its tolerance is smaller than their shift).
func Diagnose(ev []Evidence) []Suspect {
	var out []Suspect
	for _, kind := range []string{PDown, PLoss, PLatency} {
		bad := map[string][]string{}
		shift := map[string]float64{}
		type fine struct {
			path []string
			tol  float64
		}
		var fines []fine
		for _, e := range ev {
			b, g := classify(kind, e.Verdict)
			switch {
			case b:
				bad[e.Key] = e.Path
				shift[e.Key] = e.Verdict.Med - e.Verdict.Base
			case g:
				fines = append(fines, fine{e.Path, e.Verdict.Tol})
			}
		}
		if len(bad) == 0 {
			continue
		}
		var cleared func(c, k string) bool
		if kind == PLatency {
			byComp := map[string][]float64{} // component -> tolerances of the fine paths through it
			for _, f := range fines {
				for _, c := range f.path {
					byComp[c] = append(byComp[c], f.tol)
				}
			}
			cleared = func(c, k string) bool {
				for _, tol := range byComp[c] {
					if tol < shift[k] {
						return true
					}
				}
				return false
			}
		} else {
			all := map[string]bool{}
			for _, f := range fines {
				for _, c := range f.path {
					all[c] = true
				}
			}
			cleared = func(c, _ string) bool { return all[c] }
		}
		out = append(out, cover(kind, bad, cleared)...)
	}
	return out
}

// classify says whether a verdict is bad or clearly fine for a kind.
func classify(kind string, v Verdict) (bad, good bool) {
	switch kind {
	case PDown:
		return v.State == Down, v.State == OK || v.State == Degraded
	case PLoss:
		if v.State != OK && v.State != Degraded {
			return false, false
		}
		return v.Loss > 0, v.Loss < 0
	default:
		if v.State != OK && v.State != Degraded {
			return false, false
		}
		return v.Latency > 0, v.Latency < 0
	}
}

func cover(kind string, bad map[string][]string, cleared func(c, k string) bool) []Suspect {
	if len(bad) == 0 {
		return nil
	}
	covers := map[string]map[string]bool{} // component -> bad keys on paths through it
	for k, path := range bad {
		for _, c := range path {
			if cleared(c, k) {
				continue
			}
			if covers[c] == nil {
				covers[c] = map[string]bool{}
			}
			covers[c][k] = true
		}
	}
	uncovered := map[string]bool{}
	for k := range bad {
		uncovered[k] = true
	}
	var out []Suspect
	for len(uncovered) > 0 {
		best, bestN := "", 0
		for c, ks := range covers {
			n := 0
			for k := range ks {
				if uncovered[k] {
					n++
				}
			}
			if n > bestN || (n == bestN && n > 0 && rank(c) < rank(best)) || (n == bestN && n > 0 && rank(c) == rank(best) && c < best) {
				best, bestN = c, n
			}
		}
		if bestN == 0 {
			break
		}
		// every component covering exactly the same uncovered keys is an alternative
		same := func(c string) bool {
			for k := range uncovered {
				if covers[c][k] != covers[best][k] {
					return false
				}
			}
			return true
		}
		var comps []string
		for c := range covers {
			if same(c) {
				comps = append(comps, c)
			}
		}
		sort.Slice(comps, func(i, j int) bool {
			if rank(comps[i]) != rank(comps[j]) {
				return rank(comps[i]) < rank(comps[j])
			}
			return comps[i] < comps[j]
		})
		var keys []string
		for k := range uncovered {
			if covers[best][k] {
				keys = append(keys, k)
				delete(uncovered, k)
			}
		}
		sort.Strings(keys)
		out = append(out, Suspect{Kind: kind, Components: comps, Explains: keys})
	}
	// what no component explains: one suspect per check (all its failing probes together)
	byCheck := map[string][]string{}
	for k := range uncovered {
		id, _, _ := strings.Cut(k, "|")
		byCheck[id] = append(byCheck[id], k)
	}
	ids := make([]string, 0, len(byCheck))
	for id := range byCheck {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		ks := byCheck[id]
		sort.Strings(ks)
		out = append(out, Suspect{Kind: kind, Components: []string{"check:" + id}, Explains: ks, Unexplained: true})
	}
	return out
}

// rank orders alternatives: the broad, physical causes first (an uplink before the router box behind it),
// configuration last.
func rank(c string) int {
	order := []string{"uplink:", "route:", "mesh:", "gw:", "lan:", "proxy:", "box:", "probe:", "backend:", "anchor:", "svc:", "x:", "check:"}
	for i, p := range order {
		if strings.HasPrefix(c, p) {
			return i
		}
	}
	return len(order)
}

// sameSet: two component lists name the same thing (order-free).
func overlaps(a, b []string) bool {
	for _, x := range a {
		if slices.Contains(b, x) {
			return true
		}
	}
	return false
}
