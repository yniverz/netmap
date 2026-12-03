package monitor

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"
)

// A Pattern is a known, recurring deviation: "these checks get unusual jitter every day around 07:00
// for ~20 minutes" (a backup). It is created by the user from an incident ("this is expected") or
// learned after the same deviation was seen on 3 days. While it runs, it opens no anomaly incidents;
// every occurrence is watched instead, and a missing, late, much longer or much shorter one is an
// incident of its own ("pattern changed").
type Pattern struct {
	ID      string          `json:"id"`
	Name    string          `json:"name"`
	Members []PatternMember `json:"members"`
	Signal  string          `json:"signal"`  // shift | jitter
	Start   int             `json:"start"`   // minute of the day, local time
	End     int             `json:"end"`     // minute of the day when it was marked/learned (may be < Start: past midnight)
	Weekday int             `json:"weekday"` // -1 = daily, 0 (Sunday) … 6
	Source  string          `json:"source"`  // user | learned
	Created time.Time       `json:"created"`
	History []Occurrence    `json:"history,omitempty"`

	CurDay    string    `json:"cur_day,omitempty"` // occurrence being watched (local date of its window)
	CurFirst  time.Time `json:"cur_first,omitzero"`
	CurLast   time.Time `json:"cur_last,omitzero"`
	CurSeen   int       `json:"cur_seen,omitempty"` // windows with data
	Evaluated string    `json:"evaluated,omitempty"`
}

type PatternMember struct {
	Check string `json:"check"`
	By    string `json:"by"`
	Name  string `json:"name,omitempty"`
}

type Occurrence struct {
	Day     string    `json:"day"`
	Start   time.Time `json:"start,omitzero"`
	End     time.Time `json:"end,omitzero"`
	Missing bool      `json:"missing,omitempty"`
	Note    string    `json:"note,omitempty"`
}

const maxHistory = 30

func (m *Monitor) loc() *time.Location {
	if m.cfg.Location != nil {
		return m.cfg.Location
	}
	return time.Local
}

func (m *Monitor) patternsPath() string { return filepath.Join(m.cfg.DataDir, "patterns.json") }

func (m *Monitor) loadPatterns() {
	b, err := os.ReadFile(m.patternsPath())
	if err != nil {
		return
	}
	var ps []*Pattern
	if json.Unmarshal(b, &ps) == nil {
		m.patterns = ps
	}
}

// savePatterns writes the file (m.mu held).
func (m *Monitor) savePatterns() {
	b, _ := json.MarshalIndent(m.patterns, "", " ")
	tmp := m.patternsPath() + ".tmp"
	if os.WriteFile(tmp, b, 0o600) == nil {
		os.Rename(tmp, m.patternsPath())
	}
}

// expectedDur is the usual length: median of the last 7 occurrences, else the marked window.
func (p *Pattern) expectedDur() time.Duration {
	var d []time.Duration
	for i := len(p.History) - 1; i >= 0 && len(d) < 7; i-- {
		o := p.History[i]
		if !o.Missing && !o.Start.IsZero() && o.End.After(o.Start) {
			d = append(d, o.End.Sub(o.Start))
		}
	}
	if len(d) == 0 {
		span := p.End - p.Start
		if span <= 0 {
			span += 24 * 60
		}
		return time.Duration(max(span, 5)) * time.Minute
	}
	sort.Slice(d, func(i, j int) bool { return d[i] < d[j] })
	return max(d[len(d)/2], 5*time.Minute)
}

// window gives the expected start and end on the local date day.
func (p *Pattern) window(day time.Time) (time.Time, time.Time) {
	s := day.Add(time.Duration(p.Start) * time.Minute)
	return s, s.Add(p.expectedDur())
}

func (p *Pattern) onDay(day time.Time) bool { return p.Weekday < 0 || int(day.Weekday()) == p.Weekday }

func (p *Pattern) has(k key, sig string) bool {
	if p.Signal != sig {
		return false
	}
	for _, mb := range p.Members {
		if mb.Check == k.check && mb.By == k.runner {
			return true
		}
	}
	return false
}

func localDay(t time.Time, loc *time.Location) time.Time {
	y, mo, d := t.In(loc).Date()
	return time.Date(y, mo, d, 0, 0, 0, 0, loc)
}

// patternCovers says whether a known pattern explains an anomaly of k at t (m.mu held).
func (m *Monitor) patternCovers(k key, sig string, t time.Time) bool {
	for _, p := range m.patterns {
		if !p.has(k, sig) {
			continue
		}
		if !p.CurFirst.IsZero() && !p.CurLast.Before(t) {
			return true // an occurrence is running (even past its usual end – that is reported as "took longer")
		}
		for _, day := range []time.Time{localDay(t, m.loc()), localDay(t, m.loc()).AddDate(0, 0, -1)} {
			if !p.onDay(day) {
				continue
			}
			s, e := p.window(day)
			slack := max(15*time.Minute, e.Sub(s)/2)
			if !t.Before(s.Add(-15*time.Minute)) && t.Before(e.Add(slack)) {
				return true
			}
		}
	}
	return false
}

// detection is the time span in which an occurrence is looked for.
func (p *Pattern) detection(day time.Time) (time.Time, time.Time) {
	s, e := p.window(day)
	return s.Add(-30 * time.Minute), e.Add(max(30*time.Minute, e.Sub(s)))
}

// trackPatterns follows the current occurrence of every pattern and judges finished ones (m.mu held).
func (m *Monitor) trackPatterns(bucket, now time.Time) {
	changed := false
	for _, p := range m.patterns {
		need := max(1, (len(p.Members)+2)/3) // a third of the members deviating = it's happening
		for _, day := range []time.Time{localDay(bucket, m.loc()), localDay(bucket, m.loc()).AddDate(0, 0, -1)} {
			if !p.onDay(day) {
				continue
			}
			ds, de := p.detection(day)
			d := day.Format("2006-01-02")
			inWindow := !bucket.Before(ds) && bucket.Before(de)
			running := p.CurDay == d && !p.CurFirst.IsZero() && p.CurLast.Equal(bucket)
			if !inWindow && !running {
				continue
			}
			if inWindow && p.CurDay != d {
				p.CurDay, p.CurFirst, p.CurLast, p.CurSeen = d, time.Time{}, time.Time{}, 0
			}
			hit, seen := 0, false
			for _, mb := range p.Members {
				st := m.anom[key{mb.Check, mb.By}]
				if st == nil {
					continue
				}
				seen = true
				if st.get(p.Signal).raw {
					hit++
				}
			}
			if seen {
				p.CurSeen++
			}
			if hit >= need {
				if p.CurFirst.IsZero() && inWindow {
					p.CurFirst = bucket
				}
				if !p.CurFirst.IsZero() {
					p.CurLast = bucket.Add(anomStep)
				}
			}
			changed = true
		}
		// judge occurrences whose detection span is over
		for _, day := range []time.Time{localDay(now, m.loc()).AddDate(0, 0, -1), localDay(now, m.loc())} {
			d := day.Format("2006-01-02")
			if !p.onDay(day) || p.Evaluated >= d {
				continue
			}
			ds, de := p.detection(day)
			if now.Before(de) {
				continue
			}
			p.Evaluated = d
			changed = true
			if ds.Before(p.Created) || ds.Before(m.started) {
				continue // the pattern or netmap didn't exist for the whole span
			}
			m.judge(p, day, d)
		}
	}
	if changed {
		m.savePatterns()
	}
}

// judge compares one occurrence with what the pattern usually does (m.mu held).
func (m *Monitor) judge(p *Pattern, day time.Time, d string) {
	exp := p.expectedDur()
	s, _ := p.window(day)
	_, de := p.detection(day)
	clock := func(t time.Time) string { return t.In(m.loc()).Format("15:04") }
	occ := Occurrence{Day: d}
	var problem string
	switch {
	case p.CurDay != d || p.CurSeen == 0:
		return // no data for its checks in that span (netmap down, checks gone)
	case p.CurFirst.IsZero():
		occ.Missing = true
		problem = fmt.Sprintf("didn't happen today (usually around %s for about %s)", clock(s), fmtDur(exp))
	default:
		occ.Start, occ.End = p.CurFirst, p.CurLast
		dur := p.CurLast.Sub(p.CurFirst)
		switch {
		case dur > exp*3/2+10*time.Minute && !p.CurLast.Before(de):
			problem = fmt.Sprintf("is taking longer than usual – running since %s, %s so far (usually about %s)", clock(p.CurFirst), fmtDur(dur), fmtDur(exp))
		case dur > exp*3/2+10*time.Minute:
			problem = fmt.Sprintf("took %s instead of about %s (%s–%s)", fmtDur(dur), fmtDur(exp), clock(p.CurFirst), clock(p.CurLast))
		case exp >= 15*time.Minute && dur < exp/2 && exp-dur >= 10*time.Minute:
			problem = fmt.Sprintf("only took %s instead of about %s (%s–%s)", fmtDur(dur), fmtDur(exp), clock(p.CurFirst), clock(p.CurLast))
		case p.CurFirst.Sub(s) > max(20*time.Minute, exp/2):
			problem = fmt.Sprintf("started at %s instead of around %s", clock(p.CurFirst), clock(s))
		}
	}
	occ.Note = problem
	p.History = append(p.History, occ)
	if len(p.History) > maxHistory {
		p.History = p.History[len(p.History)-maxHistory:]
	}
	if problem != "" {
		mb := p.Members[0]
		m.appendEvent(Event{Check: mb.Check, By: mb.By, Name: p.Name, Kind: EvPattern, Problem: true,
			Message: fmt.Sprintf("pattern \"%s\" %s", p.Name, problem)})
		m.stateDirty = true
	}
}

// IncidentRef names an incident in a "this is expected" request.
type IncidentRef struct {
	Check string    `json:"check"`
	By    string    `json:"by"`
	Kind  string    `json:"kind"`
	Start time.Time `json:"start"`
	End   time.Time `json:"end"`
}

// MarkExpected turns anomaly incidents into known patterns (repeat: daily | weekly) – one per kind of
// deviation (a group incident can mix unusual latency and unusual jitter).
func (m *Monitor) MarkExpected(refs []IncidentRef, repeat string) ([]*Pattern, error) {
	if repeat != "daily" && repeat != "weekly" {
		return nil, errors.New("repeat must be daily or weekly")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	bySig := map[string][]IncidentRef{}
	var sigs []string
	for _, r := range refs {
		s := map[string]string{EvShift: SigShift, EvJitter: SigJitter}[r.Kind]
		if s == "" || r.Start.IsZero() {
			continue
		}
		if bySig[s] == nil {
			sigs = append(sigs, s)
		}
		bySig[s] = append(bySig[s], r)
	}
	if len(sigs) == 0 {
		return nil, errors.New("no unusual-latency or unusual-jitter incident given")
	}
	var out []*Pattern
	for _, sig := range sigs {
		out = append(out, m.markOne(bySig[sig], sig, repeat))
	}
	m.stateDirty = true
	m.savePatterns()
	return out, nil
}

func (m *Monitor) markOne(refs []IncidentRef, sig, repeat string) *Pattern {
	var members []PatternMember
	var first, last time.Time
	seen := map[key]bool{}
	for _, r := range refs {
		k := key{r.Check, r.By}
		if seen[k] {
			continue
		}
		seen[k] = true
		name := r.Check
		if c := m.checks[r.Check]; c != nil {
			name = c.Name
		}
		members = append(members, PatternMember{Check: r.Check, By: r.By, Name: name})
		end := r.End
		if end.IsZero() {
			end = time.Now()
		}
		if first.IsZero() || r.Start.Before(first) {
			first = r.Start
		}
		if end.After(last) {
			last = end
		}
	}
	day := localDay(first, m.loc())
	startMin := int(first.Sub(day).Minutes()) / 5 * 5
	endMin := (int(last.Sub(day).Minutes()) + 4) / 5 * 5 % (24 * 60)
	p := &Pattern{ID: newID(), Members: members, Signal: sig, Start: startMin, End: endMin, Weekday: -1, Source: "user",
		Created: time.Now().UTC(), History: []Occurrence{{Day: day.Format("2006-01-02"), Start: first, End: last}}, Evaluated: day.Format("2006-01-02")}
	if repeat == "weekly" {
		p.Weekday = int(day.Weekday())
	}
	p.Name = patternName(p)
	m.patterns = append(m.patterns, p)
	// the open incidents are explained now
	for _, mb := range members {
		if st := m.anom[key{mb.Check, mb.By}]; st != nil {
			if s := st.get(sig); s.open {
				s.open, s.n = false, 0
				m.appendEvent(Event{Check: mb.Check, By: mb.By, Name: mb.Name, Kind: sigEvent(sig, false),
					Message: fmt.Sprintf("%s: marked as expected (%s)", mb.Name, p.Name)})
			}
		}
	}
	return p
}

func patternName(p *Pattern) string {
	who := p.Members[0].Name
	if len(p.Members) > 1 {
		who += fmt.Sprintf(" +%d", len(p.Members)-1)
	}
	when := "daily"
	if p.Weekday >= 0 {
		when = time.Weekday(p.Weekday).String() + "s"
	}
	what := "jitter"
	if p.Signal == SigShift {
		what = "latency"
	}
	return fmt.Sprintf("%s · %s %s %02d:%02d", who, what, when, p.Start/60, p.Start%60)
}

func newID() string {
	b := make([]byte, 6)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// learnFrom checks after an anomaly ended whether it happened at about the same time on 3 days
// within a week; then it becomes a learned pattern (m.mu held).
func (m *Monitor) learnFrom(k key, c *Check, sig string, end time.Time) {
	open, closeK := sigEvent(sig, true), sigEvent(sig, false)
	type occ struct{ start, end time.Time }
	var occs []occ
	var cur *occ
	for _, e := range m.events {
		if e.Check != k.check || e.By != k.runner || e.Time.Before(end.Add(-8*24*time.Hour)) {
			continue
		}
		switch e.Kind {
		case open:
			occs = append(occs, occ{start: e.Time})
			cur = &occs[len(occs)-1]
		case closeK:
			if cur != nil && cur.end.IsZero() {
				cur.end = e.Time
			}
		}
	}
	if len(occs) == 0 {
		return
	}
	last := occs[len(occs)-1]
	if m.patternCovers(k, sig, last.start) {
		return
	}
	mod := func(t time.Time) int { return int(t.Sub(localDay(t, m.loc())).Minutes()) }
	near := func(a, b int) bool { d := a - b; d = (d%1440 + 1440) % 1440; return d <= 20 || d >= 1420 }
	days := map[string]bool{}
	var starts []int
	var durs []time.Duration
	for _, o := range occs {
		if !near(mod(o.start), mod(last.start)) {
			continue
		}
		days[localDay(o.start, m.loc()).Format("2006-01-02")] = true
		starts = append(starts, mod(o.start))
		if !o.end.IsZero() {
			durs = append(durs, o.end.Sub(o.start))
		}
	}
	if len(days) < 3 {
		return
	}
	sort.Ints(starts)
	sort.Slice(durs, func(i, j int) bool { return durs[i] < durs[j] })
	startMin := starts[len(starts)/2] / 5 * 5
	dur := 15 * time.Minute
	if len(durs) > 0 {
		dur = durs[len(durs)/2]
	}
	endMin := (startMin + int(dur.Minutes()) + 4) / 5 * 5 % 1440
	// join a learned pattern of the same kind at the same time (several checks, one cause)
	for _, p := range m.patterns {
		if p.Source == "learned" && p.Signal == sig && p.Weekday < 0 && near(p.Start, startMin) {
			p.Members = append(p.Members, PatternMember{Check: k.check, By: k.runner, Name: c.Name})
			p.Name = patternName(p)
			m.savePatterns()
			return
		}
	}
	p := &Pattern{ID: newID(), Members: []PatternMember{{Check: k.check, By: k.runner, Name: c.Name}}, Signal: sig, Start: startMin,
		End: endMin, Weekday: -1, Source: "learned", Created: time.Now().UTC(), Evaluated: localDay(end, m.loc()).Format("2006-01-02")}
	for _, o := range occs {
		if near(mod(o.start), startMin) && !o.end.IsZero() {
			p.History = append(p.History, Occurrence{Day: localDay(o.start, m.loc()).Format("2006-01-02"), Start: o.start, End: o.end})
		}
	}
	p.Name = patternName(p)
	m.patterns = append(m.patterns, p)
	m.savePatterns()
	m.appendEvent(Event{Check: k.check, By: k.runner, Name: p.Name, Kind: EvLearned,
		Message: fmt.Sprintf("learned a daily pattern: %s gets unusual %s around %02d:%02d for about %s (seen on %d days) – it no longer alerts, but a missing or changed occurrence will",
			c.Name, map[string]string{SigShift: "latency", SigJitter: "jitter"}[sig], startMin/60, startMin%60, fmtDur(dur), len(days))})
}

// PatternInfo is a pattern plus what the UI shows about it.
type PatternInfo struct {
	*Pattern
	ExpectedMin int         `json:"expected_min"`
	Last        *Occurrence `json:"last,omitempty"`
}

// Patterns lists the known patterns.
func (m *Monitor) Patterns() []PatternInfo {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []PatternInfo{}
	for _, p := range m.patterns {
		cp := *p
		pi := PatternInfo{Pattern: &cp, ExpectedMin: int(p.expectedDur().Minutes())}
		if n := len(p.History); n > 0 {
			o := p.History[n-1]
			pi.Last = &o
		}
		out = append(out, pi)
	}
	return out
}

// DeletePattern forgets a pattern.
func (m *Monitor) DeletePattern(id string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i, p := range m.patterns {
		if p.ID == id {
			m.patterns = append(m.patterns[:i], m.patterns[i+1:]...)
			m.savePatterns()
			return true
		}
	}
	return false
}
