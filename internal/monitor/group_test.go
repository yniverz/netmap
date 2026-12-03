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
