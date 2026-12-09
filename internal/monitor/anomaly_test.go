package monitor

import (
	"math/rand/v2"
	"strings"
	"testing"
	"time"

	"github.com/yniverz/netmap/internal/checks"
	"github.com/yniverz/netmap/internal/model"
	"github.com/yniverz/netmap/internal/tsdb"
)

// The synthetic timeline lies in the past (the last day is yesterday), so tsdb tier selection and
// "created before" guards behave like in production.
func anomSetup(t *testing.T) (*Monitor, *tsdb.Series, time.Time) {
	t.Helper()
	m := New(Config{DataDir: t.TempDir(), Location: time.UTC})
	m.Derive(&model.Model{Nodes: []*model.Node{{ID: "a", Kind: "external", Label: "Site A", Address: "203.0.113.5"}}}, nil)
	m.started = time.Now().AddDate(0, 0, -30)
	m.mu.Lock()
	s := m.seriesFor(key{"ping:a", Server})
	m.mu.Unlock()
	day0 := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -1) // midnight, yesterday
	return m, s, day0
}

// fill writes one sample per minute; spike(t) says whether the echoes scatter at t.
func fill(t *testing.T, s *tsdb.Series, from, to time.Time, spike func(time.Time) bool) {
	t.Helper()
	r := rand.New(rand.NewPCG(1, 2))
	for ts := from; ts.Before(to); ts = ts.Add(time.Minute) {
		med := 0.2 + r.Float64()*0.02
		mx := med + 0.1 + r.Float64()*0.05
		if spike != nil && spike(ts) {
			mx = med + 6 + r.Float64()
		}
		if err := s.Add(tsdb.Sample{Time: ts, OK: true, Min: med - 0.05, Med: med, Max: mx}); err != nil {
			t.Fatal(err)
		}
	}
}

func ticks(m *Monitor, from, to time.Time) {
	for ts := from.Truncate(anomStep); !ts.After(to); ts = ts.Add(anomStep) {
		m.anomalyTick(ts.Add(20 * time.Second))
	}
}

func kindsOf(m *Monitor, want ...string) string {
	var k []string
	for _, e := range m.Events("", 1000, 0) {
		for _, w := range want {
			if e.Kind == w {
				k = append([]string{e.Kind}, k...)
			}
		}
	}
	return strings.Join(k, ",")
}

func at(day time.Time, hhmm string) time.Time {
	d, _ := time.Parse("15:04", hhmm)
	return day.Add(time.Duration(d.Hour())*time.Hour + time.Duration(d.Minute())*time.Minute)
}

func between(a, b time.Time) func(time.Time) bool {
	return func(t time.Time) bool { return !t.Before(a) && t.Before(b) }
}

func TestAnomalyJitterJump(t *testing.T) {
	m, s, day0 := anomSetup(t)
	fill(t, s, day0.AddDate(0, 0, -8), day0.Add(14*time.Hour), between(at(day0, "12:00"), at(day0, "12:30")))
	ticks(m, at(day0, "11:00"), at(day0, "13:30"))
	if got := kindsOf(m, EvJitter, EvJitterOK, EvShift); got != "jitter,jitter_ok" {
		t.Fatalf("events %q, want jitter,jitter_ok", got)
	}
	inc := m.Incidents("ping:a", 0, time.Time{})
	if len(inc.Past) != 1 || inc.Past[0].Kind != EvJitter {
		t.Fatalf("incident: %+v", inc)
	}
}

func TestAnomalyQuietWhenSteady(t *testing.T) {
	m, s, day0 := anomSetup(t)
	fill(t, s, day0.AddDate(0, 0, -8), day0.Add(14*time.Hour), nil)
	ticks(m, at(day0, "08:00"), at(day0, "13:30"))
	if got := kindsOf(m, EvJitter, EvShift); got != "" {
		t.Fatalf("steady series raised %q", got)
	}
}

func TestAnomalyDailyEventIsNormal(t *testing.T) {
	m, s, day0 := anomSetup(t)
	daily := func(ts time.Time) bool { h, mi, _ := ts.Clock(); return h == 7 && mi < 20 }
	fill(t, s, day0.AddDate(0, 0, -8), day0.Add(10*time.Hour), daily)
	ticks(m, at(day0, "06:30"), at(day0, "08:30"))
	if got := kindsOf(m, EvJitter); got != "" {
		t.Fatalf("a daily 07:00 spike seen on 7 days must be normal, got %q", got)
	}
}

// yesterday's backup marked as expected: today's runs without incident, and is judged normal
func markedBackup(t *testing.T, todaySpike func(time.Time) bool) (*Monitor, time.Time) {
	m, s, day0 := anomSetup(t)
	prev := day0.AddDate(0, 0, -1)
	fill(t, s, day0.AddDate(0, 0, -3), day0, between(at(prev, "07:00"), at(prev, "07:20")))
	fill(t, s, day0, day0.Add(12*time.Hour), todaySpike)
	ps, err := m.MarkExpected([]IncidentRef{{Check: "ping:a", By: Server, Kind: EvJitter, Start: at(prev, "07:00"), End: at(prev, "07:20")}}, "daily")
	if err != nil {
		t.Fatal(err)
	}
	p := ps[0]
	m.mu.Lock()
	p.Created = day0.AddDate(0, 0, -2)
	m.mu.Unlock()
	ticks(m, at(day0, "06:00"), at(day0, "09:00"))
	return m, day0
}

func TestPatternSuppressesAndIsNormal(t *testing.T) {
	m, day0 := markedBackup(t, between(at(day0Of(t), "07:00"), at(day0Of(t), "07:20")))
	_ = day0
	if got := kindsOf(m, EvJitter, EvPattern); got != "" {
		t.Fatalf("expected backup: got %q", got)
	}
	ps := m.Patterns()
	if len(ps) != 1 || len(ps[0].History) != 2 || ps[0].History[1].Missing || ps[0].History[1].Note != "" {
		t.Fatalf("pattern history: %+v", ps[0].History)
	}
}

func TestPatternMissing(t *testing.T) {
	m, _ := markedBackup(t, nil)
	if got := kindsOf(m, EvPattern); got != "pattern" {
		t.Fatalf("missing backup: got %q", got)
	}
	if e := m.Events("", 1, 0)[0]; !strings.Contains(e.Message, "didn't happen") {
		t.Errorf("message %q", e.Message)
	}
}

func TestPatternTookLonger(t *testing.T) {
	m, _ := markedBackup(t, between(at(day0Of(t), "07:00"), at(day0Of(t), "08:10")))
	if got := kindsOf(m, EvPattern, EvJitter); got != "pattern" {
		t.Fatalf("long backup: want one pattern event and no extra jitter incident, got %q", got)
	}
	if e := m.Events("", 1, 0)[0]; !strings.Contains(e.Message, "longer than usual") {
		t.Errorf("message %q", e.Message)
	}
}

func TestLearnsAfterThreeDays(t *testing.T) {
	m, s, day0 := anomSetup(t)
	daily := func(ts time.Time) bool {
		h, mi, _ := ts.Clock()
		return h == 7 && mi < 20 && !ts.Before(day0.AddDate(0, 0, -2))
	}
	fill(t, s, day0.AddDate(0, 0, -4), day0.Add(10*time.Hour), daily)
	for d := -2; d <= 0; d++ {
		day := day0.AddDate(0, 0, d)
		ticks(m, at(day, "06:30"), at(day, "08:30"))
	}
	if got := kindsOf(m, EvLearned); got != "learned" {
		t.Fatalf("expected a learned pattern after 3 days, events %q", kindsOf(m, EvJitter, EvJitterOK, EvLearned))
	}
	ps := m.Patterns()
	if len(ps) != 1 || ps[0].Source != "learned" || ps[0].Start/60 != 7 {
		t.Fatalf("pattern %+v", ps)
	}
}

// A steady 5.5 ms line (0.2 ms usual spread) with a few echoes 2–4 ms slow in several minutes of a window,
// over and over: statistically far out, but nothing anyone would act on (seen on the VPS 2026-12-03).
func TestSmallSpreadOnSteadyLineIsNotJitter(t *testing.T) {
	m, s, day0 := anomSetup(t)
	r := rand.New(rand.NewPCG(3, 4))
	for ts := day0.AddDate(0, 0, -8); ts.Before(day0.Add(14 * time.Hour)); ts = ts.Add(time.Minute) {
		med := 5.5 + r.Float64()*0.2
		mx := med + 0.1 + r.Float64()*0.2
		if !ts.Before(at(day0, "12:00")) && ts.Before(at(day0, "13:00")) && ts.Minute()%5 < 3 {
			mx = med + 2 + r.Float64()*2 // three minutes of every window
		}
		s.Add(tsdb.Sample{Time: ts, OK: true, Min: med - 0.1, Med: med, Max: mx})
	}
	ticks(m, at(day0, "11:00"), at(day0, "13:30"))
	if got := kindsOf(m, EvJitter, EvGroup); got != "" {
		t.Fatalf("2–4 ms of extra spread on a 5.5 ms line must not count, got %q", got)
	}
}

func day0Of(t *testing.T) time.Time { return time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -1) }

var _ = checks.Ping

func TestPatternShorter(t *testing.T) {
	m, _ := markedBackup(t, between(at(day0Of(t), "07:00"), at(day0Of(t), "07:05")))
	if got := kindsOf(m, EvPattern); got != "pattern" {
		t.Fatalf("short backup: got %q", got)
	}
	if e := m.Events("", 1, 0)[0]; !strings.Contains(e.Message, "only took") {
		t.Errorf("message %q", e.Message)
	}
}

func TestNoAnomalyPerCheck(t *testing.T) {
	m, s, day0 := anomSetup(t)
	m.mu.Lock()
	m.settings.Checks["ping:a"] = &CheckSettings{Rules: Rules{NoAnomaly: ptr(true)}}
	m.mu.Unlock()
	fill(t, s, day0.AddDate(0, 0, -8), day0.Add(14*time.Hour), between(at(day0, "12:00"), at(day0, "12:30")))
	ticks(m, at(day0, "11:00"), at(day0, "13:30"))
	if got := kindsOf(m, EvJitter, EvShift); got != "" {
		t.Fatalf("excluded check raised %q", got)
	}
}

func TestAnomalySurvivesRestart(t *testing.T) {
	m, s, day0 := anomSetup(t)
	fill(t, s, day0.AddDate(0, 0, -8), day0.Add(14*time.Hour), between(at(day0, "12:00"), at(day0, "13:00")))
	ticks(m, at(day0, "11:00"), at(day0, "12:30")) // open, still going
	if got := kindsOf(m, EvJitter, EvJitterOK); got != "jitter" {
		t.Fatalf("before restart %q", got)
	}
	m2 := New(Config{DataDir: m.cfg.DataDir, Location: time.UTC}) // same data dir = restart
	m2.Derive(&model.Model{Nodes: []*model.Node{{ID: "a", Kind: "external", Label: "Site A", Address: "203.0.113.5"}}}, nil)
	m2.started = m.started
	s.Close()
	m2.mu.Lock()
	m2.seriesFor(key{"ping:a", Server}) // in production the first measurement after start opens it
	m2.mu.Unlock()
	if inc := m2.Incidents("ping:a", 0, time.Time{}); len(inc.Current) != 1 {
		t.Fatalf("the open incident must survive a restart: %+v", inc)
	}
	ticks(m2, at(day0, "12:35"), at(day0, "13:30"))
	if got := kindsOf(m2, EvJitter, EvJitterOK); got != "jitter,jitter_ok" {
		t.Fatalf("after restart: want no second opening, got %q", got)
	}
}

func TestStrayEchoesAreNotJitter(t *testing.T) {
	m, s, day0 := anomSetup(t)
	// one slow echo per 5 minutes for 40 minutes: the 5-minute maximum jumps, but it's one minute each time
	stray := func(ts time.Time) bool {
		return !ts.Before(at(day0, "12:00")) && ts.Before(at(day0, "12:40")) && ts.Minute()%5 == 2
	}
	fill(t, s, day0.AddDate(0, 0, -8), day0.Add(14*time.Hour), stray)
	ticks(m, at(day0, "11:00"), at(day0, "13:30"))
	if got := kindsOf(m, EvJitter); got != "" {
		t.Fatalf("stray single echoes must not be unusual jitter, got %q", got)
	}
}

func TestBaselineRestart(t *testing.T) {
	// a permanent step (e.g. checks now take the public path): an incident without a restart, none with one
	step := func(restart bool) string {
		m, s, day0 := anomSetup(t)
		for ts := day0.AddDate(0, 0, -8); ts.Before(day0.Add(15 * time.Hour)); ts = ts.Add(time.Minute) {
			med := 5.0 + float64(ts.Minute()%3)*0.05
			if !ts.Before(at(day0, "12:00")) {
				med += 35
			}
			s.Add(tsdb.Sample{Time: ts, OK: true, Min: med - 0.1, Med: med, Max: med + 0.2})
		}
		if restart {
			st := m.Settings()
			st.BaselineSince = at(day0, "12:00")
			m.SetSettings(st)
		}
		ticks(m, at(day0, "11:30"), at(day0, "14:30"))
		return kindsOf(m, EvShift)
	}
	if got := step(false); got != "shift" {
		t.Fatalf("without restart: %q", got)
	}
	if got := step(true); got != "" {
		t.Fatalf("with restart: %q", got)
	}
}

func TestIncidentTimesMatchTheDeviation(t *testing.T) {
	m, s, day0 := anomSetup(t)
	fill(t, s, day0.AddDate(0, 0, -8), day0.Add(14*time.Hour), between(at(day0, "12:00"), at(day0, "12:30")))
	ticks(m, at(day0, "11:00"), at(day0, "13:30"))
	inc := m.Incidents("ping:a", 0, time.Time{})
	if len(inc.Past) != 1 {
		t.Fatalf("incidents: %+v", inc)
	}
	i := inc.Past[0]
	if !i.Start.Equal(at(day0, "12:00")) || !i.End.Equal(at(day0, "12:30")) {
		t.Fatalf("incident %s – %s, want 12:00 – 12:30 (the deviation, not when it was noticed)", i.Start.Format("15:04"), i.End.Format("15:04"))
	}
}
