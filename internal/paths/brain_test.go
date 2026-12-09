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

func testBrain(t *testing.T) (*Brain, *fakeNotifier) {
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
func feed(b *Brain, at time.Time, fail func(*Task) bool, skip ...string) {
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
	b, n := testBrain(t)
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
	b, n := testBrain(t)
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
	b, n := testBrain(t)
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
	b, n := testBrain(t)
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
	b, n := testBrain(t)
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
	b, _ := testBrain(t)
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
	b, n := testBrain(t)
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
