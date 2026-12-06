package monitor

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// Incident is one problem from start to end, built from the event log: "down" … "up",
// "latency" … "latency_ok", and so on. Route changes are incidents without a duration.
type Incident struct {
	Check    string        `json:"check"`
	By       string        `json:"by"`
	Name     string        `json:"name"`
	Kind     string        `json:"kind"` // down | latency | loss | cert | route | offline
	Start    time.Time     `json:"start"`
	End      time.Time     `json:"end,omitzero"` // zero while it lasts
	Open     bool          `json:"open"`
	Cleared  bool          `json:"cleared,omitempty"` // ended without a recovery (check removed, peer went offline)
	StartMsg string        `json:"start_msg"`
	EndMsg   string        `json:"end_msg,omitempty"`
	Notified bool          `json:"notified,omitempty"`
	Members  []GroupMember `json:"members,omitempty"`  // group incidents
	Analysis *AnalysisNote `json:"analysis,omitempty"` // set by the API when an analyst runs
	// Event: the id of the event this incident is part of (incidents at the same time touching the same place)
	Event string `json:"event,omitempty"`
	// Group: where the check sat on the map when the incident began (from the event log)
	Group []string `json:"group,omitempty"`
}

// Incidents lists what is wrong now and what was wrong before.
type Incidents struct {
	Current []Incident `json:"current"`
	Past    []Incident `json:"past"`
	More    bool       `json:"more"` // older past incidents exist (ask again with before=<end of the last one>)
	// Events: incidents that belong together, by id (only events of two or more incidents)
	Events map[string]EventInfo `json:"events,omitempty"`
}

// incidentKind maps an event kind to its incident kind and whether it opens (true) or closes it.
var incidentKind = map[string]struct {
	kind string
	open bool
}{
	EvDown: {EvDown, true}, EvUp: {EvDown, false},
	EvLatency: {EvLatency, true}, EvLatencyOK: {EvLatency, false},
	EvLoss: {EvLoss, true}, EvLossOK: {EvLoss, false},
	EvCert: {EvCert, true}, EvCertOK: {EvCert, false},
	EvOffline: {EvOffline, true}, EvOnline: {EvOffline, false},
	EvShift: {EvShift, true}, EvShiftOK: {EvShift, false},
	EvJitter: {EvJitter, true}, EvJitterOK: {EvJitter, false},
	EvGroup: {EvGroup, true}, EvGroupOK: {EvGroup, false},
}

// Incidents builds current and past incidents (check = one check only, limit = past entries,
// before = only past incidents that ended before this time).
func (m *Monitor) Incidents(check string, limit int, before time.Time) Incidents {
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	type ik struct{ check, by, kind string }
	open := map[ik]*Incident{}
	var past []Incident
	for _, e := range m.events { // oldest first
		if check != "" && e.Check != check && e.Check != "trace:"+check && e.Check != groupCheck {
			continue // group incidents are kept here and filtered by membership below
		}
		if e.Kind == EvRoute || e.Kind == EvPattern || e.Kind == EvLearned {
			past = append(past, Incident{Check: trimTrace(e.Check), By: e.By, Name: e.Name, Kind: e.Kind, Start: e.Time, End: e.Time, Group: e.Group,
				StartMsg: e.Message, Notified: e.Notified})
			continue
		}
		if e.Kind == EvCleared { // closes whatever was open for this check and runner
			for k, in := range open {
				if k.check == e.Check && k.by == e.By && k.kind != EvOffline {
					in.End, in.EndMsg, in.Open, in.Cleared = e.Time, e.Message, false, true
					past = append(past, *in)
					delete(open, k)
				}
			}
			continue
		}
		ki, ok := incidentKind[e.Kind]
		if !ok {
			continue
		}
		k := ik{e.Check, e.By, ki.kind}
		if ki.open {
			if open[k] == nil {
				open[k] = &Incident{Check: e.Check, By: e.By, Name: e.Name, Kind: ki.kind, Start: e.Time, Open: true, Group: e.Group,
					StartMsg: e.Message, Notified: e.Notified, Members: e.Members}
			}
		} else if in := open[k]; in != nil {
			in.End, in.EndMsg, in.Open = e.Time, e.Message, false
			if len(e.Members) > 0 {
				in.Members, in.Name = e.Members, e.Name // everything that joined while it lasted
			}
			past = append(past, *in)
			delete(open, k)
		}
	}
	out := Incidents{Current: []Incident{}, Past: []Incident{}}
	// for one check, a group incident counts only if the check took part in it
	belongs := func(in *Incident) bool {
		if check == "" || in.Kind != EvGroup {
			return true
		}
		for _, mb := range in.Members {
			if mb.Check == check {
				return true
			}
		}
		return false
	}
	for k, in := range open {
		if m.stillActive(k.check, k.by, k.kind) {
			if k.kind == EvGroup {
				in.Members = m.group.list()
				in.Name = fmt.Sprintf("%d checks at once", len(in.Members))
			}
			if belongs(in) {
				out.Current = append(out.Current, *in)
			}
			continue
		}
		// the log has no end (state was dropped, check removed): show it as over, end unknown
		in.Open, in.Cleared = false, true
		past = append(past, *in)
	}
	// events are found over everything (before the past list is cut to its limit)
	out.Events = m.groupEvents(out.Current, past)
	sort.Slice(out.Current, func(i, j int) bool {
		if a, b := severity(out.Current[i].Kind), severity(out.Current[j].Kind); a != b {
			return a > b
		}
		return out.Current[i].Start.After(out.Current[j].Start)
	})
	endOf := func(in Incident) time.Time {
		if in.End.IsZero() {
			return in.Start
		}
		return in.End
	}
	sort.Slice(past, func(i, j int) bool { return endOf(past[i]).After(endOf(past[j])) })
	for _, in := range past {
		if !before.IsZero() && !endOf(in).Before(before) || !belongs(&in) {
			continue
		}
		if len(out.Past) == limit {
			out.More = true
			break
		}
		out.Past = append(out.Past, in)
	}
	return out
}

// stillActive asks the alert engine whether an open incident is really still going on (m.mu held).
func (m *Monitor) stillActive(check, by, kind string) bool {
	if kind == EvGroup {
		if m.group.open { // the open incident shows everything that joined so far
			return true
		}
		return false
	}
	if p, ok := strings.CutPrefix(check, probeCheck); ok && kind == EvDown {
		return m.probeLost[p] // a probe that stopped reporting
	}
	c := m.checks[check]
	if c == nil {
		return false
	}
	if kind == EvOffline {
		return c.peer && !c.online
	}
	if kind == EvShift || kind == EvJitter {
		return m.anomalyActive(check, by, kind) && !(c.peer && !c.online)
	}
	if c.peer && !c.online {
		return false // an offline peer is not an outage; a down from before it left is over
	}
	a := m.alerts[key{check, by}]
	if a == nil {
		return false
	}
	switch kind {
	case EvDown:
		return a.Down
	case EvLatency:
		return a.LatHigh
	case EvLoss:
		return a.LossHigh
	case EvCert:
		return a.CertWarned
	}
	return false
}

func (m *Monitor) anomalyActive(check, by, kind string) bool {
	st := m.anom[key{check, by}]
	if st == nil {
		return false
	}
	return st.get(map[string]string{EvShift: SigShift, EvJitter: SigJitter}[kind]).open
}

func severity(kind string) int {
	switch kind {
	case EvDown:
		return 4
	case EvLoss, EvLatency:
		return 3
	case EvGroup:
		return 3
	case EvCert, EvShift, EvJitter:
		return 2
	}
	return 1
}

func trimTrace(id string) string {
	if len(id) > 6 && id[:6] == "trace:" {
		return id[6:]
	}
	return id
}
