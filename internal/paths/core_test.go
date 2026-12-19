package paths

import (
	"context"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yniverz/netmap/internal/checks"
)

type fakeNotifier struct {
	mu   sync.Mutex
	msgs []string
}

func (f *fakeNotifier) Name() string { return "fake" }
func (f *fakeNotifier) Send(_ context.Context, s string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.msgs = append(f.msgs, s)
	return nil
}

func testCore(t *testing.T) (*Core, *fakeNotifier) {
	t.Helper()
	n := &fakeNotifier{}
	b, err := New(Config{DataDir: t.TempDir(), Notifier: n, SelfName: "a1", PublicURL: "https://netmap.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	topo, probes := fixture()
	b.topo = topo
	for _, p := range probes {
		ps := &probeState{Probe: p, CfgSite: p.Site, LastSeen: time.Now()}
		b.probes[p.Name] = ps
	}
	b.replan()
	return b, n
}

// feed one round of results at time `at`: fail decides per task
func feed(b *Core, at time.Time, fail func(*Task) bool, skip ...string) {
	by := map[string][]checks.Result{}
	for _, tk := range b.tasks {
		if tk.Trace || tk.Kind == KReport || slices.Contains(skip, tk.Probe) {
			continue
		}
		r := checks.Result{Check: tk.ID, Time: at, Sent: 5, Received: 5, Med: 10}
		if fail(tk) {
			r.Received, r.Error, r.Loss = 0, "timeout", 1
		}
		by[tk.Probe] = append(by[tk.Probe], r)
	}
	for p, rs := range by {
		b.Results(p, rs)
	}
	b.mu.Lock()
	for _, p := range b.probes {
		if !slices.Contains(skip, p.Name) {
			p.LastSeen = at
		}
	}
	b.mu.Unlock()
}

func TestProblemLifecycle(t *testing.T) {
	b, n := testCore(t)
	t0 := time.Now().Add(-time.Hour)
	ok := func(*Task) bool { return false }
	broken := func(tk *Task) bool { return slices.Contains(tk.Path, "box:nas") }
	now := t0
	step := func(f func(*Task) bool) {
		feed(b, now, f)
		b.Evaluate(context.Background(), now)
		now = now.Add(time.Minute)
	}
	for range 3 {
		step(ok)
	}
	if len(b.problems) != 0 {
		t.Fatalf("healthy network has problems: %+v", b.problems[0])
	}
	for range 6 {
		step(broken)
	}
	if len(b.problems) != 1 || b.problems[0].State != Open {
		t.Fatalf("want one open problem, got %+v", b.problems)
	}
	if !strings.Contains(b.problems[0].Title, "nas") {
		t.Fatalf("title: %s", b.problems[0].Title)
	}
	if len(n.msgs) != 1 || !strings.Contains(n.msgs[0], "nas down") || !strings.Contains(n.msgs[0], "#problem=") {
		t.Fatalf("want one message, got %q", n.msgs)
	}
	for range 8 {
		step(ok)
	}
	if len(b.problems) != 0 || len(b.recent) != 1 || b.recent[0].State != Closed {
		t.Fatalf("want it closed: open=%+v %+v recent=%+v", *b.problems[0], b.problems[0].Explains, b.recent)
	}
	if len(n.msgs) != 2 || !strings.HasPrefix(n.msgs[1], "🟢 Resolved") {
		t.Fatalf("want a resolved message, got %q", n.msgs)
	}
}

func TestShortBlipIsNoProblem(t *testing.T) {
	b, n := testCore(t)
	now := time.Now().Add(-time.Hour)
	for i := range 10 {
		feed(b, now, func(tk *Task) bool { return i == 4 && slices.Contains(tk.Path, "box:nas") })
		b.Evaluate(context.Background(), now)
		now = now.Add(time.Minute)
	}
	if len(n.msgs) != 0 {
		t.Fatalf("a single failed round must not notify: %q", n.msgs)
	}
}

func TestIntermittentHostIsSilent(t *testing.T) {
	b, n := testCore(t)
	now := time.Now().Add(-time.Hour)
	for i := range 10 {
		feed(b, now, func(tk *Task) bool { return i >= 2 && slices.Contains(tk.Path, "box:game") })
		b.Evaluate(context.Background(), now)
		now = now.Add(time.Minute)
	}
	if len(b.problems) != 1 || !b.problems[0].Silent || len(n.msgs) != 0 {
		t.Fatalf("game pc off: want a silent problem, got %+v msgs %q", b.problems, n.msgs)
	}
}

func TestMutedComponent(t *testing.T) {
	b, n := testCore(t)
	b.SetRule("box:nas", Rule{MuteUntil: time.Now().Add(24 * time.Hour)})
	now := time.Now().Add(-time.Hour)
	for i := range 10 {
		feed(b, now, func(tk *Task) bool { return i >= 2 && slices.Contains(tk.Path, "box:nas") })
		b.Evaluate(context.Background(), now)
		now = now.Add(time.Minute)
	}
	if len(n.msgs) != 0 {
		t.Fatalf("muted: %q", n.msgs)
	}
}

func TestSilentProbeSite(t *testing.T) {
	b, n := testCore(t)
	now := time.Now().Add(-time.Hour)
	for i := range 14 {
		down := i >= 3
		var skip []string
		if down {
			skip = []string{"b1"} // site b's probe can't report
		}
		feed(b, now, func(tk *Task) bool { return down && slices.Contains(tk.Path, "uplink:b") }, skip...)
		b.Evaluate(context.Background(), now)
		now = now.Add(time.Minute)
	}
	if len(b.problems) != 1 || !slices.Contains(b.problems[0].Components, "uplink:b") {
		for _, p := range b.problems {
			t.Logf("%s %s %v %d %v", p.Kind, p.State, p.Components, len(p.Explains), p.Explains[:min(3, len(p.Explains))])
		}
		t.Fatalf("want one problem blaming uplink:b")
	}
	if len(n.msgs) != 1 {
		t.Fatalf("one message, got %q", n.msgs)
	}
}

func TestStatePersists(t *testing.T) {
	b, _ := testCore(t)
	feed(b, time.Now(), func(*Task) bool { return false })
	b.SetRule("box:nas", Rule{Never: true})
	b.Close()
	b2, err := New(Config{DataDir: b.cfg.DataDir, SelfName: "a1"})
	if err != nil {
		t.Fatal(err)
	}
	if len(b2.hist) == 0 || !b2.rules["box:nas"].Never || b2.peerKey != b.peerKey {
		t.Fatalf("state not restored: hist %d rules %v", len(b2.hist), b2.rules)
	}
}

// checks notice an outage at different moments: still one problem, one message
func TestStaggeredDetection(t *testing.T) {
	b, n := testCore(t)
	now := time.Now().Add(-time.Hour)
	for i := range 16 {
		var skip []string
		if i >= 4 {
			skip = []string{"c1", "c2"}
		}
		feed(b, now, func(tk *Task) bool {
			if !slices.Contains(tk.Path, "uplink:c") {
				return false
			}
			early := len(tk.ID)%2 == 0
			return i >= 3 && early || i >= 5
		}, skip...)
		b.Evaluate(context.Background(), now)
		now = now.Add(time.Minute)
	}
	open := 0
	for _, p := range b.problems {
		if p.State == Open {
			open++
			if !slices.Contains(p.Components, "uplink:c") {
				t.Errorf("open problem not about uplink:c: %v", p.Components)
			}
		}
	}
	if open != 1 || len(n.msgs) != 1 {
		for _, p := range b.problems {
			t.Logf("%s %s %v", p.Kind, p.State, p.Components)
		}
		t.Fatalf("want one open problem and one message, got %d / %q", open, n.msgs)
	}
}

func TestJudgeLevelShift(t *testing.T) {
	h := &history{EverOK: true, Base: 8, Spread: 0.2}
	at := time.Now()
	set := func(med float64) Verdict {
		h.Ring = nil
		for i := range 5 {
			h.add(checks.Result{Check: "x", Time: at.Add(time.Duration(i-5) * time.Minute), Sent: 5, Received: 5, Med: med})
		}
		return h.judge("ping", 60, at)
	}
	if v := set(13); v.Latency != 1 || v.LatBig {
		t.Fatalf("+5 ms on a steady 8 ms path: a level shift, got %+v", v)
	}
	if v := set(20); v.Latency != 1 || !v.LatBig {
		t.Fatalf("+12 ms: a jump, got %+v", v)
	}
	if v := set(8.5); v.Latency != -1 {
		t.Fatalf("+0.5 ms: normal, got %+v", v)
	}
	if v := set(9.2); v.Latency != 0 {
		t.Fatalf("+1.2 ms: no vote, got %+v", v)
	}
	h.Spread = 2 // a jittery path needs more
	if v := set(13); v.Latency == 1 {
		t.Fatalf("+5 ms on a path that moves ±2 ms is no shift, got %+v", v)
	}
}

// feedMed: one round where every path answers with a latency of med(task)
func feedMed(b *Core, at time.Time, med func(*Task) float64) {
	by := map[string][]checks.Result{}
	for _, tk := range b.tasks {
		if tk.Trace || tk.Kind == KReport {
			continue
		}
		by[tk.Probe] = append(by[tk.Probe], checks.Result{Check: tk.ID, Time: at, Sent: 5, Received: 5, Med: med(tk)})
	}
	for p, rs := range by {
		b.Results(p, rs)
	}
	b.mu.Lock()
	for _, p := range b.probes {
		p.LastSeen = at
	}
	b.mu.Unlock()
}

// a steady network learns its normal level; then every path through the VPS uplink gets 5 ms slower for good
func shiftScenario(t *testing.T, routeChange bool) (*Core, *fakeNotifier, func(int), func() *Problem, *bool) {
	b, n := testCore(t)
	now := time.Now().Add(-6 * time.Hour)
	base := func(*Task) float64 { return 8 }
	feedMed(b, now, base)
	b.mu.Lock()
	for _, h := range b.hist {
		h.Base, h.Spread = 8, 0.1
	}
	b.mu.Unlock()
	on := true
	shifted := func(tk *Task) float64 {
		if on && slices.Contains(tk.Path, "uplink:v") {
			return 13 // +5 ms: below the coarse rule (8 × 1.3 + 3 = 13.4) – a level shift only
		}
		return 8
	}
	if routeChange {
		b.mu.Lock()
		for k, tk := range b.tasks {
			if tk.Trace && slices.Contains(tk.Path, "uplink:v") {
				b.routes[k] = []RouteEntry{
					{First: now.Add(-time.Hour), Last: now, Hops: []checks.Hop{{TTL: 1, IP: "192.0.2.254"}, {TTL: 2, IP: "198.51.100.1"}}, Reach: true},
					{First: now.Add(time.Minute), Last: now.Add(time.Minute), Hops: []checks.Hop{{TTL: 1, IP: "192.0.2.254"}, {TTL: 2, IP: "203.0.113.77", Name: "ams.example.net"}, {TTL: 3, IP: "198.51.100.1"}}, Reach: true},
				}
			}
		}
		b.mu.Unlock()
	}
	run := func(minutes int) {
		for range minutes {
			now = now.Add(time.Minute)
			feedMed(b, now, shifted)
			b.Evaluate(context.Background(), now)
		}
	}
	latency := func() *Problem {
		for _, p := range append(append([]*Problem{}, b.problems...), b.recent...) {
			if p.Kind == PLatency {
				return p
			}
		}
		return nil
	}
	return b, n, run, latency, &on
}

func TestSmallShiftOpensWhenItStays(t *testing.T) {
	_, n, run, latency, _ := shiftScenario(t, false)
	run(25)
	p := latency()
	if p == nil || p.State != Pending || !slices.Contains(p.Components, "uplink:v") {
		t.Fatalf("after 25 min: want a pending latency problem on uplink:v, got %+v", p)
	}
	run(25)
	if p := latency(); p.State != Open || len(n.msgs) != 1 || !strings.Contains(n.msgs[0], "Slow: VPS uplink") {
		t.Fatalf("after 50 min: want it open with one message, got %s %q", p.State, n.msgs)
	}
	run(30)
	if len(n.msgs) != 1 {
		t.Fatalf("a growing or shrinking size is no update: %q", n.msgs)
	}
}

func TestShiftWithRouteChangeOpensEarly(t *testing.T) {
	_, n, run, latency, _ := shiftScenario(t, true)
	run(14)
	p := latency()
	if p == nil || p.State != Open {
		t.Fatalf("with a route change: want it open after ~11 min, got %+v", p)
	}
	if len(n.msgs) != 1 || !strings.Contains(n.msgs[0], "route ") || !strings.Contains(n.msgs[0], "hop 2 now 203.0.113.77 (ams.example.net)") {
		t.Fatalf("message should carry the route change: %q", n.msgs)
	}
}

func TestShiftBecomesNewNormal(t *testing.T) {
	b, n, run, latency, _ := shiftScenario(t, true)
	run(14)
	b.mu.Lock() // the normal level catches up with the shift (in production: the 24 h median, ~12 h later)
	for k, h := range b.hist {
		if tk := b.tasks[k]; tk != nil && slices.Contains(tk.Path, "uplink:v") {
			h.Base = 13
		}
	}
	b.mu.Unlock()
	run(8)
	p := latency()
	if p.State != Closed || p.Outcome != "new normal" {
		t.Fatalf("want closed as new normal, got %s %q", p.State, p.Outcome)
	}
	if last := n.msgs[len(n.msgs)-1]; !strings.HasPrefix(last, "🔵 New normal: VPS uplink") {
		t.Fatalf("last message: %q", last)
	}
}

// a 25-minute bump without a route change (like a nightly backup run) never becomes a problem
func TestShortSmallShiftStaysQuiet(t *testing.T) {
	_, n, run, _, on := shiftScenario(t, false)
	run(25)
	*on = false
	run(20)
	if len(n.msgs) != 0 {
		t.Fatalf("a short bump notified: %q", n.msgs)
	}
}

// with a notify limit (NETMAP_NOTIFY_LATENCY_MS): a +5 ms shift opens, but quietly, and is hidden while pending
func TestNotifyLatencyLimit(t *testing.T) {
	b, n, run, latency, _ := shiftScenario(t, true)
	b.cfg.NotifyLatency = 500
	run(5)
	if p := latency(); p == nil || p.State != Pending || p.Quiet == "" {
		t.Fatalf("want a quiet pending problem, got %+v", p)
	}
	for _, p := range b.State(time.Now()).Problems {
		if p.Kind == PLatency && p.State == Pending {
			t.Fatal("a pending problem below the limit must not be shown")
		}
	}
	run(10)
	p := latency()
	if p.State != Open || !p.Silent || len(n.msgs) != 0 {
		t.Fatalf("want it open, not notified, no message; got %s silent=%v %q", p.State, p.Silent, n.msgs)
	}
	shown := false
	for _, q := range b.State(time.Now()).Problems {
		shown = shown || q == p
	}
	if !shown {
		t.Fatal("an open problem below the limit is still shown")
	}
	// it grows past the limit: now it's sent
	b.cfg.NotifyLatency = 4
	run(1)
	if len(n.msgs) != 1 || !strings.Contains(n.msgs[0], "Slow: VPS uplink") {
		t.Fatalf("crossing the limit sends it: %q", n.msgs)
	}
}

// the notify limit counts only what lasts: a spike of seconds (an HTTP check hanging) doesn't send anything, a
// slowdown that stays 5 min past the limit does
func TestNotifyLatencyLimitNeedsItToLast(t *testing.T) {
	b, n := testCore(t)
	b.cfg.NotifyLatency = 500
	now := time.Now().Add(-6 * time.Hour)
	feedMed(b, now, func(*Task) float64 { return 8 })
	b.mu.Lock()
	for _, h := range b.hist {
		h.Base, h.Spread = 8, 0.1
	}
	b.mu.Unlock()
	extra := 0.0
	run := func(minutes int) {
		for range minutes {
			now = now.Add(time.Minute)
			feedMed(b, now, func(tk *Task) float64 {
				if !slices.Contains(tk.Path, "uplink:v") {
					return 8
				}
				return 8 + extra
			})
			b.Evaluate(context.Background(), now)
		}
	}
	latency := func() *Problem {
		for _, p := range append(append([]*Problem{}, b.problems...), b.recent...) {
			if p.Kind == PLatency {
				return p
			}
		}
		return nil
	}
	extra = 30 // a jump, opens after 10 min, quietly
	run(15)
	p := latency()
	if p == nil || p.State != Open || !p.Silent || len(n.msgs) != 0 {
		t.Fatalf("want a quiet open problem, got %+v %q", p, n.msgs)
	}
	extra = 2000 // 3 min of +2 s: the 5-result median is high for ~3 rounds only
	run(3)
	extra = 30
	run(6)
	if p.Peak < 1000 || p.Held >= 500 || len(n.msgs) != 0 {
		t.Fatalf("a short spike must not count: peak %.0f held %.0f %q", p.Peak, p.Held, n.msgs)
	}
	extra = 800 // stays: counts after 5 min of it in the median
	run(4)
	if len(n.msgs) != 0 {
		t.Fatalf("sent before it lasted 5 min: %q", n.msgs)
	}
	run(6)
	if p.Held < 500 || len(n.msgs) != 1 {
		t.Fatalf("a lasting +800 ms is sent once: held %.0f %q", p.Held, n.msgs)
	}
}

// a problem that was sent before the limits applied (or by a spike) and is below them now ends without a message
func TestNoResolvedForQuietProblem(t *testing.T) {
	b, n := testCore(t)
	b.cfg.NotifyLatency = 500
	b.problems = []*Problem{{ID: 1, Kind: PLatency, State: Open, Notified: true, Peak: 1982, Held: 0,
		LastSeen: time.Now().Add(-10 * time.Minute)}}
	if msgs := b.advance(nil, time.Now()); len(msgs) != 0 || len(b.problems) != 0 {
		t.Fatalf("want it closed without a message, got %q (%d open), %q", msgs, len(b.problems), n.msgs)
	}
}

// the size of a latency suspect: pings/TCP when it has any (HTTP checks carry the server's time too), the lower
// median of an even count
func TestPeakOfPrefersPings(t *testing.T) {
	b, _ := testCore(t)
	add := func(k, kind string, extra float64) {
		b.tasks[k] = &Task{Spec: checks.Spec{ID: k, Kind: kind}}
		b.verdicts[k] = Verdict{Base: 20, Med: 20 + extra}
	}
	add("ping1|x", checks.Ping, 7)
	add("ping2|x", checks.Ping, 70)
	add("web1|x", checks.HTTP, 2000)
	add("web2|x", checks.HTTP, 2500)
	add("web3|x", checks.HTTP, 1900)
	if got := b.peakOf(Suspect{Kind: PLatency, Explains: []string{"ping1|x", "ping2|x", "web1|x", "web2|x", "web3|x"}}); got != 7 {
		t.Fatalf("pings decide, lower median of two: want 7, got %.0f", got)
	}
	if got := b.peakOf(Suspect{Kind: PLatency, Explains: []string{"web1|x", "web2|x", "web3|x"}}); got != 2000 {
		t.Fatalf("only HTTP paths: their median, want 2000, got %.0f", got)
	}
}

func TestProblemHold(t *testing.T) {
	p := &Problem{}
	t0 := time.Now()
	for i, v := range []float64{900, 900, 900, 900, 900} {
		if h := p.hold(t0.Add(time.Duration(i)*time.Minute), v); h != 0 {
			t.Fatalf("minute %d: younger than 5 min, want 0, got %.0f", i, h)
		}
	}
	if h := p.hold(t0.Add(5*time.Minute), 900); h != 900 {
		t.Fatalf("5 min of 900: want 900, got %.0f", h)
	}
	if h := p.hold(t0.Add(6*time.Minute), 40); h != 40 {
		t.Fatalf("a drop counts at once: want 40, got %.0f", h)
	}
	if len(p.levels) > 7 {
		t.Fatalf("old levels kept: %d", len(p.levels))
	}
}

func TestQuietLossAndAlwaysDown(t *testing.T) {
	b, _ := testCore(t)
	b.cfg.QuietLoss, b.cfg.NotifyLatency = true, 500
	for kind, want := range map[string]bool{PLoss: true, PLatency: true, PDown: false, "cert": false} {
		if got := b.quietWhy(&Problem{Kind: kind, Peak: 20, Held: 20}) != ""; got != want {
			t.Errorf("%s: quiet=%v, want %v", kind, got, want)
		}
	}
	if b.quietWhy(&Problem{Kind: PLatency, Peak: 600, Held: 600}) != "" {
		t.Error("+600 ms for 5 min is above the limit: sent")
	}
	if b.quietWhy(&Problem{Kind: PLatency, Peak: 2000, Held: 20}) == "" {
		t.Error("a +2000 ms spike that didn't last is below the limit: quiet")
	}
}

// a pending problem carried over a restart (no Quiet mark yet) is hidden all the same
func TestPendingQuietWithoutMark(t *testing.T) {
	b, _ := testCore(t)
	b.cfg.NotifyLatency = 500
	b.problems = []*Problem{{ID: 1, Kind: PLatency, State: Pending, Peak: 900}, {ID: 2, Kind: PDown, State: Pending}}
	v := b.visible()
	if len(v) != 1 || v[0].ID != 2 {
		t.Fatalf("want only the down problem visible, got %d", len(v))
	}
}

func TestProblemView(t *testing.T) {
	b, _, run, latency, _ := shiftScenario(t, false)
	run(50)
	p := latency()
	if p == nil {
		t.Fatal("no latency problem")
	}
	v, ok := b.ProblemView(p.ID, time.Now())
	if !ok || len(v.Paths) == 0 || v.Problem != p || !v.From.Before(p.FirstSeen) {
		t.Fatalf("view: ok=%v paths=%d from=%v first=%v", ok, len(v.Paths), v.From, p.FirstSeen)
	}
	for _, pp := range v.Paths {
		if pp.Base <= 0 || pp.Name == "" || pp.Probe == "" {
			t.Fatalf("path without base/name/probe: %+v", pp)
		}
	}
	if _, ok := b.ProblemView(99999, time.Now()); ok {
		t.Fatal("unknown id must not be found")
	}
}

func TestRetire(t *testing.T) {
	b, n := testCore(t)
	now := time.Now().Add(-time.Hour)
	down := false
	fail := func(tk *Task) bool { return down && slices.Contains(tk.Path, "box:nas") }
	for range 3 { // healthy first (a check that never answered is unproven, not down)
		now = now.Add(time.Minute)
		feed(b, now, fail)
		b.Evaluate(context.Background(), now)
	}
	down = true
	for range 8 {
		now = now.Add(time.Minute)
		feed(b, now, fail)
		b.Evaluate(context.Background(), now)
	}
	var p *Problem
	for _, q := range b.problems {
		if q.Kind == PDown && slices.Equal(q.Components, []string{"box:nas"}) {
			p = q
		}
	}
	if p == nil || p.State != Open {
		t.Fatalf("want an open outage of box:nas, got %+v", b.problems)
	}
	b.mu.RLock()
	why := b.retireCheck(p)
	b.mu.RUnlock()
	if why != "" {
		t.Fatalf("a clear outage must be retirable: %s", why)
	}
	sent := len(n.msgs)
	if err := b.Retire(context.Background(), p.ID, now); err != nil {
		t.Fatal(err)
	}
	if p.State != Closed || p.Outcome != "retired" || len(n.msgs) != sent+1 || !strings.Contains(n.msgs[sent], "Retired") {
		t.Fatalf("retired: state %s outcome %s msgs %q", p.State, p.Outcome, n.msgs)
	}
	for range 10 { // still down: off, no new problem
		now = now.Add(time.Minute)
		feed(b, now, fail)
		b.Evaluate(context.Background(), now)
	}
	for _, q := range b.problems {
		if slices.Contains(q.Components, "box:nas") {
			t.Fatalf("no problem while retired: %+v", q)
		}
	}
	for k, tk := range b.tasks {
		if slices.Contains(tk.Path, "box:nas") && !tk.Trace && b.verdicts[k].State != Off {
			t.Fatalf("%s: want off while retired, got %s", k, b.verdicts[k].State)
		}
	}
	if len(b.State(now).Retired) != 1 {
		t.Fatal("the start page lists it as retired")
	}
	down = false // it answers again: the retirement ends by itself
	for range 3 {
		now = now.Add(time.Minute)
		feed(b, now, fail)
		b.Evaluate(context.Background(), now)
	}
	if r, ok := b.rules["box:nas"]; ok && !r.RetiredAt.IsZero() {
		t.Fatal("retirement must end when it answers again")
	}
	if last := n.msgs[len(n.msgs)-1]; !strings.Contains(last, "Back:") {
		t.Fatalf("want a back message, got %q", last)
	}
}

// an unclear cause, or a probe that still reaches it: not retirable
func TestRetireRefused(t *testing.T) {
	b, _ := testCore(t)
	for _, c := range []struct {
		p    *Problem
		want string
	}{
		{&Problem{Kind: PLatency, State: Open, Components: []string{"box:nas"}}, "only an outage"},
		{&Problem{Kind: PDown, State: Open, Components: []string{"uplink:a", "lan:a"}}, "isn't clear"},
		{&Problem{Kind: PDown, State: Open, Components: []string{"uplink:a"}}, "machine or a service"},
		{&Problem{Kind: PDown, State: Open, Components: []string{"box:nas"}}, "no check sees it down"},
	} {
		if why := b.retireCheck(c.p); !strings.Contains(why, c.want) {
			t.Errorf("%v: want %q, got %q", c.p.Components, c.want, why)
		}
	}
}

// all services behind NetBird SSO failing together while the others through the same proxy answer: one problem
// (the sign-in, which asks the management), not one per service
func TestSSOServicesFailingTogetherAreOneProblem(t *testing.T) {
	b, n := testCore(t)
	b.mu.Lock()
	b.topo.Services = append(b.topo.Services, &Service{Domain: "ops.example.com", Cluster: "main.proxy.example", Mode: "http",
		Auth: "sso", Monitor: true, Instance: []string{"proxyhost"}, Backend: &Backend{Host: "apps", Addr: "10.10.4.20", Port: 9100, Proto: "http"}})
	b.topo.Index()
	b.replan()
	sso := 0
	for _, tk := range b.tasks {
		if tk.Kind != KService {
			continue
		}
		has := slices.Contains(tk.Path, "auth:main.proxy.example")
		if want := tk.Subject == "admin.example.com" || tk.Subject == "ops.example.com"; has != want {
			t.Fatalf("%s: auth component %v, want %v", tk.Key(), has, want)
		}
		if has {
			sso++
		}
	}
	b.mu.Unlock()
	if sso == 0 {
		t.Fatal("no SSO service checks planned")
	}
	now := time.Now().Add(-time.Hour)
	for range 3 { // they worked before
		now = now.Add(time.Minute)
		feed(b, now, func(*Task) bool { return false })
		b.Evaluate(context.Background(), now)
	}
	fail := func(tk *Task) bool { return slices.Contains(tk.Path, "auth:main.proxy.example") }
	for range 8 {
		now = now.Add(time.Minute)
		feed(b, now, fail)
		b.Evaluate(context.Background(), now)
	}
	var down []*Problem
	for _, p := range b.problems {
		if p.Kind == PDown {
			down = append(down, p)
		}
	}
	if len(down) != 1 || !slices.Contains(down[0].Components, "auth:main.proxy.example") {
		t.Fatalf("want one problem on the SSO sign-in, got %d: %+v", len(down), down)
	}
	if len(n.msgs) != 1 || !strings.Contains(n.msgs[0], "NetBird SSO sign-in (main.proxy.example) down") {
		t.Fatalf("one message naming the sign-in: %q", n.msgs)
	}
}

// a check that measures something else for a moment (at a start, before the probes' facts are back) gets its
// history back when it returns
func TestParkedHistoryComesBack(t *testing.T) {
	b, _ := testCore(t)
	b.mu.Lock()
	defer b.mu.Unlock()
	var tk *Task
	for _, x := range b.tasks {
		if !x.Trace && x.Kind != KReport && x.Spec.Kind == checks.Ping {
			tk = x
			break
		}
	}
	key := tk.Key()
	h := &history{Base: 12, EverOK: true}
	b.hist[key] = h
	tasks := make([]*Task, 0, len(b.tasks))
	for _, x := range b.tasks {
		tasks = append(tasks, x)
	}
	b.carry(tasks)
	target := tk.Spec.Target
	tk.Spec.Target = "other.example.net"
	b.carry(tasks)
	if b.hist[key] == h {
		t.Fatal("measuring something else must not keep the old history")
	}
	tk.Spec.Target = target
	b.carry(tasks)
	if b.hist[key] != h {
		t.Fatal("the history must come back with the old measurement")
	}
}

// a slowdown's cause narrowing or widening is no news; moving elsewhere is; an outage narrowing is
func TestUpdateOnlyWhenTheCauseMoves(t *testing.T) {
	for _, tc := range []struct {
		kind  string
		comps []string
		want  bool
	}{
		{PLatency, []string{"uplink:c"}, false},
		{PLatency, []string{"uplink:b"}, true},
		{PDown, []string{"uplink:c"}, true},
	} {
		b, _ := testCore(t)
		b.cfg.NotifyLatency = 500
		old := time.Now().Add(-time.Hour)
		p := &Problem{ID: 1, Kind: tc.kind, State: Open, Notified: true, NotifiedAt: old, FirstSeen: old, StableSince: old,
			Opened: old, LastSeen: old, Held: 900, Components: []string{"uplink:c", "lan:c"}, Explains: []string{"k|c1"}}
		p.sentComps = p.Components
		b.problems = []*Problem{p}
		msgs := b.advance([]Suspect{{Kind: tc.kind, Components: tc.comps, Explains: []string{"k|c1"}}}, time.Now())
		if got := len(msgs) == 1 && strings.Contains(msgs[0], "Now: "); got != tc.want {
			t.Errorf("%s %v: update sent %v, want %v (%q)", tc.kind, tc.comps, got, tc.want, msgs)
		}
	}
}

// hosts: a checked host without results yet is "unknown", a host nobody checks is left out (UI: "not checked")
func TestStateHostsUnknownVsUnchecked(t *testing.T) {
	b, _ := testCore(t)
	checked := map[string]bool{}
	for _, tk := range b.tasks {
		if tk.Kind == KLocal && !tk.Trace {
			checked[tk.Subject] = true
		}
	}
	if len(checked) == 0 {
		t.Fatal("fixture has no local host checks")
	}
	st := b.State(time.Now())
	for h := range checked {
		if st.Hosts[h] != Unknown {
			t.Fatalf("%s: checked but no result yet, want unknown, got %q", h, st.Hosts[h])
		}
	}
	for id := range b.topo.Hosts {
		if _, ok := st.Hosts[id]; ok && !checked[id] {
			t.Fatalf("%s has no check but is in the state's hosts", id)
		}
	}
	now := time.Now()
	feed(b, now, func(*Task) bool { return false })
	b.Evaluate(context.Background(), now)
	st = b.State(now)
	for h := range checked {
		if st.Hosts[h] == Unknown || st.Hosts[h] == "" {
			t.Fatalf("%s: want a state after results, got %q", h, st.Hosts[h])
		}
	}
}
