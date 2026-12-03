package monitor

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/yniverz/netmap/internal/model"
	"github.com/yniverz/netmap/internal/tsdb"
)

// groupSetup creates n ping checks with 8 days of quiet history.
func groupSetup(t *testing.T, n int) (*Monitor, []*tsdb.Series, time.Time) {
	t.Helper()
	m := New(Config{DataDir: t.TempDir(), Location: time.UTC})
	var nodes []*model.Node
	for i := 0; i < n; i++ {
		nodes = append(nodes, &model.Node{ID: fmt.Sprintf("h%d", i), Kind: "external", Label: fmt.Sprintf("Host %d", i), Address: fmt.Sprintf("203.0.113.%d", 10+i)})
	}
	m.Derive(&model.Model{Nodes: nodes}, nil)
	m.started = time.Now().AddDate(0, 0, -30)
	day0 := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -1)
	var ss []*tsdb.Series
	for i := 0; i < n; i++ {
		m.mu.Lock()
		s := m.seriesFor(key{fmt.Sprintf("ping:h%d", i), Server})
		m.mu.Unlock()
		ss = append(ss, s)
	}
	return m, ss, day0
}

// slower: the median rises for a short while (a full uplink), like 2026-12-03 15:04–15:10
func slower(t *testing.T, s *tsdb.Series, day0 time.Time, blip func(time.Time) bool) {
	t.Helper()
	for ts := day0.AddDate(0, 0, -8); ts.Before(day0.Add(14 * time.Hour)); ts = ts.Add(time.Minute) {
		med := 5.0 + float64(ts.Minute()%3)*0.05
		if blip != nil && blip(ts) {
			med += 8
		}
		s.Add(tsdb.Sample{Time: ts, OK: true, Min: med - 0.1, Med: med, Max: med + 0.2})
	}
}

func TestGroupIncidentShortBlip(t *testing.T) {
	m, ss, day0 := groupSetup(t, 6)
	blip := between(at(day0, "12:00"), at(day0, "12:10")) // 10 minutes: too short for single-check incidents
	for i, s := range ss {
		if i < 4 {
			slower(t, s, day0, blip)
		} else {
			slower(t, s, day0, nil)
		}
	}
	ticks(m, at(day0, "11:30"), at(day0, "13:00"))
	if got := kindsOf(m, EvGroup, EvGroupOK, EvShift); got != "group,group_ok" {
		t.Fatalf("events %q, want one group incident and no single-check ones", got)
	}
	inc := m.Incidents("", 0, time.Time{})
	var g *Incident
	for i := range inc.Past {
		if inc.Past[i].Kind == EvGroup {
			g = &inc.Past[i]
		}
	}
	if g == nil || len(g.Members) != 4 || !strings.Contains(g.StartMsg, "4 checks unusual at the same time") {
		t.Fatalf("group incident: %+v", g)
	}
}

func TestGroupNeedsEnoughChecks(t *testing.T) {
	m, ss, day0 := groupSetup(t, 6)
	blip := between(at(day0, "12:00"), at(day0, "12:10"))
	for i, s := range ss {
		if i < 2 {
			slower(t, s, day0, blip)
		} else {
			slower(t, s, day0, nil)
		}
	}
	ticks(m, at(day0, "11:30"), at(day0, "13:00"))
	if got := kindsOf(m, EvGroup); got != "" {
		t.Fatalf("2 checks with the default of 3 must not be a group, got %q", got)
	}
	s := m.Settings()
	s.GroupMin = 2
	m.SetSettings(s)
	m2, ss2, _ := groupSetup(t, 6)
	m2.SetSettings(s)
	for i, s := range ss2 {
		if i < 2 {
			slower(t, s, day0, blip)
		} else {
			slower(t, s, day0, nil)
		}
	}
	ticks(m2, at(day0, "11:30"), at(day0, "13:00"))
	if got := kindsOf(m2, EvGroup); got != "group" {
		t.Fatalf("with group_min 2: got %q", got)
	}
}

func TestGroupSilencesMemberNotifications(t *testing.T) {
	m, ss, day0 := groupSetup(t, 4)
	long := between(at(day0, "12:00"), at(day0, "12:40")) // long enough for single-check incidents too
	for _, s := range ss {
		slower(t, s, day0, long)
	}
	ticks(m, at(day0, "11:30"), at(day0, "13:30"))
	sent := map[string]int{}
	for _, e := range m.Events("", 1000, 0) {
		if e.Notified {
			sent[e.Kind]++
		}
	}
	if sent[EvGroup] != 1 || sent[EvShift] != 0 {
		t.Fatalf("one message for the group, none for its members: %v (events %q)", sent, kindsOf(m, EvGroup, EvShift))
	}
}

func TestGroupMinDefaultForOldSettings(t *testing.T) {
	var s Settings // a settings file written before group_min existed
	s.sanitize()
	if s.GroupMin != 3 {
		t.Fatalf("missing group_min must become 3, got %d", s.GroupMin)
	}
}

func TestGroupIgnoresOneBadMinute(t *testing.T) {
	// 2026-12-03: one slow minute on a gateway (51 ms instead of 17) counted as "unusual latency" through the
	// window's average; the window's latency level is the median of its minutes now
	m, ss, day0 := groupSetup(t, 4)
	one := between(at(day0, "12:02"), at(day0, "12:03"))
	for _, s := range ss {
		slower(t, s, day0, one)
	}
	ticks(m, at(day0, "11:30"), at(day0, "13:00"))
	if got := kindsOf(m, EvGroup, EvShift); got != "" {
		t.Fatalf("one bad minute must not be unusual, got %q", got)
	}
}

func TestGroupMemberSpans(t *testing.T) {
	m, ss, day0 := groupSetup(t, 5)
	for i, s := range ss {
		switch {
		case i < 3: // 12:00–12:10
			slower(t, s, day0, between(at(day0, "12:00"), at(day0, "12:10")))
		case i == 3: // a straggler 12:05–12:20 keeps the group open, but is its own story
			slower(t, s, day0, between(at(day0, "12:05"), at(day0, "12:20")))
		default:
			slower(t, s, day0, nil)
		}
	}
	ticks(m, at(day0, "11:30"), at(day0, "13:00"))
	inc := m.Incidents("ping:h0", 0, time.Time{})
	var g *Incident
	for i := range inc.Past {
		if inc.Past[i].Kind == EvGroup {
			g = &inc.Past[i]
		}
	}
	if g == nil || !g.Start.Equal(at(day0, "12:00")) {
		t.Fatalf("group for ping:h0 (as member): %+v", inc)
	}
	for _, mb := range g.Members {
		if mb.Check == "ping:h0" && (!mb.From.Equal(at(day0, "12:00")) || !mb.To.Equal(at(day0, "12:10"))) {
			t.Fatalf("member span %s – %s, want 12:00 – 12:10", mb.From.Format("15:04"), mb.To.Format("15:04"))
		}
	}
	if other := m.Incidents("ping:h4", 0, time.Time{}); len(other.Past)+len(other.Current) != 0 {
		t.Fatalf("a check that wasn't part of it must not list the group: %+v", other)
	}
}
