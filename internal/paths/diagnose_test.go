package paths

import (
	"slices"
	"strings"
	"testing"
	"time"
)

// scenario: evaluate every planned (non-trace) task with fail(task) → state, then diagnose.
func scenario(t *testing.T, fail func(tk *Task) (state string, loss, lat int)) []Suspect {
	t.Helper()
	topo, probes := fixture()
	tasks := Plan(topo, probes, "a")
	var ev []Evidence
	for _, tk := range tasks {
		if tk.Trace {
			continue
		}
		st, loss, lat := fail(tk)
		if st == "" {
			st, loss, lat = OK, -1, -1
		}
		v := Verdict{State: st, Loss: loss, Latency: lat, Base: 10, Med: 10, Tol: 1}
		if lat > 0 {
			v.Med = 20
		}
		ev = append(ev, Evidence{Key: tk.Key(), Path: tk.Path, Verdict: v})
	}
	return Diagnose(ev)
}

func through(tk *Task, c string) bool { return slices.Contains(tk.Path, c) }

func only(t *testing.T, got []Suspect, kind string, want ...string) {
	t.Helper()
	var ks []Suspect
	for _, s := range got {
		if s.Kind == kind {
			ks = append(ks, s)
		}
	}
	if len(ks) != 1 {
		t.Fatalf("%s: want one suspect %v, got %+v", kind, want, ks)
	}
	for _, w := range want {
		if !slices.Contains(ks[0].Components, w) {
			t.Fatalf("%s: want %v among %v (explains %d)", kind, w, ks[0].Components, len(ks[0].Explains))
		}
	}
}

// a site's uplink dies: its probes go silent (unknown), everything into it fails
func TestUplinkDown(t *testing.T) {
	got := scenario(t, func(tk *Task) (string, int, int) {
		if tk.From == "b" {
			return Unknown, 0, 0
		}
		if tk.Kind == KReport && tk.From == "b" || through(tk, "uplink:b") {
			return Down, 0, 0
		}
		return "", 0, 0
	})
	only(t, got, PDown, "uplink:b")
}

// only the path between two sites breaks (both still reach everything else)
func TestRouteBetweenTwoSites(t *testing.T) {
	got := scenario(t, func(tk *Task) (string, int, int) {
		if through(tk, "route:b~c") {
			return Down, 0, 0
		}
		return "", 0, 0
	})
	only(t, got, PDown, "route:b~c")
}

// NetBird tunnel between two sites broken, internet path fine
func TestMeshBetweenTwoSites(t *testing.T) {
	got := scenario(t, func(tk *Task) (string, int, int) {
		if through(tk, "mesh:a~c") {
			return Down, 0, 0
		}
		return "", 0, 0
	})
	only(t, got, PDown, "mesh:a~c")
}

func TestProxyDown(t *testing.T) {
	got := scenario(t, func(tk *Task) (string, int, int) {
		if through(tk, "proxy:main.proxy.example") {
			return Down, 0, 0
		}
		return "", 0, 0
	})
	only(t, got, PDown, "proxy:main.proxy.example")
}

func TestBackendDown(t *testing.T) {
	got := scenario(t, func(tk *Task) (string, int, int) {
		if through(tk, "backend:10.10.4.20:3000") {
			return Down, 0, 0
		}
		return "", 0, 0
	})
	only(t, got, PDown, "backend:10.10.4.20:3000")
}

func TestServiceConfigBroken(t *testing.T) {
	got := scenario(t, func(tk *Task) (string, int, int) {
		if through(tk, "svc:files.example.com") {
			return Down, 0, 0
		}
		return "", 0, 0
	})
	only(t, got, PDown, "svc:files.example.com")
}

func TestHostDown(t *testing.T) {
	got := scenario(t, func(tk *Task) (string, int, int) {
		if through(tk, "box:apps") {
			return Down, 0, 0
		}
		return "", 0, 0
	})
	only(t, got, PDown, "box:apps")
}

func TestGatewaysOfSiteBroken(t *testing.T) {
	got := scenario(t, func(tk *Task) (string, int, int) {
		if through(tk, "gw:b") {
			return Down, 0, 0
		}
		return "", 0, 0
	})
	only(t, got, PDown, "gw:b")
}

func TestProbeHostDown(t *testing.T) {
	got := scenario(t, func(tk *Task) (string, int, int) {
		if tk.Probe == "c2" {
			return Unknown, 0, 0
		}
		if through(tk, "probe:c2") {
			return Down, 0, 0
		}
		return "", 0, 0
	})
	only(t, got, PDown, "probe:c2")
}

// one anchor unreachable from one site only
func TestAnchorRoute(t *testing.T) {
	got := scenario(t, func(tk *Task) (string, int, int) {
		if through(tk, pair("route", "c", "192.0.2.2")) {
			return Down, 0, 0
		}
		return "", 0, 0
	})
	only(t, got, PDown, pair("route", "c", "192.0.2.2"))
}

// packet loss on a site's uplink: only some of its paths show it at a time, the rest have no vote
func TestLossOnUplink(t *testing.T) {
	n := 0
	got := scenario(t, func(tk *Task) (string, int, int) {
		if through(tk, "uplink:c") {
			n++
			if n%3 == 0 {
				return OK, 0, -1 // between thresholds: no vote
			}
			return Degraded, 1, -1
		}
		return "", 0, 0
	})
	only(t, got, PLoss, "uplink:c")
	for _, s := range got {
		if s.Kind == PDown {
			t.Fatalf("no down suspect expected: %+v", s)
		}
	}
}

func TestLatencyOnRoute(t *testing.T) {
	got := scenario(t, func(tk *Task) (string, int, int) {
		if through(tk, "route:a~v") {
			return Degraded, -1, 1
		}
		return "", 0, 0
	})
	only(t, got, PLatency, "route:a~v")
}

// delay in bursts behind site b's uplink: some checks through it are slow, others (probed between the bursts) fine –
// one suspect "slow at times" on the uplink instead of one per check
func TestLatencyAtTimes(t *testing.T) {
	n := 0
	got := scenario(t, func(tk *Task) (string, int, int) {
		if through(tk, "uplink:b") && tk.Kind != KAnchor && tk.Kind != KReport {
			if n++; n%2 == 0 {
				return Degraded, -1, 1
			}
		}
		return "", 0, 0
	})
	only(t, got, PLatency, "uplink:b")
	for _, s := range got {
		if s.Kind == PLatency && !s.Intermittent {
			t.Fatalf("want slow at times: %+v", s)
		}
	}
}

// two unrelated slow checks stay apart
func TestLatencyAtTimesNeedsAGroup(t *testing.T) {
	n := 0
	got := scenario(t, func(tk *Task) (string, int, int) {
		if through(tk, "uplink:b") && tk.Kind != KAnchor && tk.Kind != KReport {
			if n++; n == 2 || n == 5 {
				return Degraded, -1, 1
			}
		}
		return "", 0, 0
	})
	for _, s := range got {
		if s.Intermittent {
			t.Fatalf("two slow paths are no group: %+v", s)
		}
	}
}

func TestNothingWrong(t *testing.T) {
	if got := scenario(t, func(tk *Task) (string, int, int) { return "", 0, 0 }); len(got) != 0 {
		t.Fatalf("want nothing, got %+v", got)
	}
}

func TestPlanShape(t *testing.T) {
	topo, probes := fixture()
	tasks := Plan(topo, probes, "a")
	find := func(key string) *Task {
		for _, tk := range tasks {
			if tk.Key() == key {
				return tk
			}
		}
		t.Fatalf("no task %s", key)
		return nil
	}
	e2e := find("svc:pbx.example.com|c1")
	want := "probe:c1 lan:c uplink:c route:c~v uplink:v box:edge route:a~v mesh:a~v uplink:a lan:a box:proxyhost proxy:main.proxy.example route:a~b mesh:a~b uplink:b gw:b lan:b box:pbx backend:10.20.1.50:80 svc:pbx.example.com"
	if got := strings.Join(e2e.Path, " "); got != want {
		t.Fatalf("e2e path\n got %s\nwant %s", got, want)
	}
	sso := find("svc:admin.example.com|b1")
	if through(sso, "box:apps") {
		t.Fatalf("SSO service must stop at the proxy: %v", sso.Path)
	}
	find("partner:a2|a1")
	find("routed:b-router|c1")
	find("host:nas|a2")
	find("be:10.20.1.50:80|b1")
	for _, tk := range tasks {
		if strings.HasSuffix(tk.ID, "laptop") {
			t.Fatalf("clients are never checked: %s", tk.Key())
		}
		if tk.Kind == KLocal && tk.Subject == "game" && tk.Probe == "b1" {
			t.Fatal("local checks stay in their site")
		}
	}
	// two probes of a site run half an interval apart
	if a, b := find("host:nas|a1"), find("host:nas|a2"); a.Slot == b.Slot {
		t.Fatalf("partner probes on the same slot %d", a.Slot)
	}
}

func TestRouterPingsDontVoteLoss(t *testing.T) {
	topo, probes := fixture()
	for _, tk := range Plan(topo, probes, "a") {
		last := tk.Path[len(tk.Path)-1]
		router := strings.HasSuffix(last, "-router") && strings.HasPrefix(last, "box:") && tk.Spec.Kind == "ping"
		if (tk.Kind == KPublic || router) != tk.NoLoss {
			t.Errorf("%s: NoLoss=%v", tk.Key(), tk.NoLoss)
		}
	}
}

func TestNoBackendCheckHint(t *testing.T) {
	topo, probes := fixture()
	for _, s := range topo.Services {
		if s.Domain == "pbx.example.com" {
			s.NoBackendCheck = true
		}
	}
	e2e := false
	for _, tk := range Plan(topo, probes, "a") {
		if tk.ID == "be:10.20.1.50:80" {
			t.Fatalf("backend of pbx.example.com still checked by %s", tk.Probe)
		}
		e2e = e2e || tk.ID == "svc:pbx.example.com"
	}
	if !e2e {
		t.Fatal("the end-to-end check must stay")
	}
}

// an outage ends: the quick paths through site b's uplink are fine again (only since a minute) while slower checks
// still show their last failures from before – they stay one cause with the uplink instead of a problem each; a path
// that was fine for long already rules the uplink out (a separate fault)
func TestRecoveryStaysOneCause(t *testing.T) {
	t0 := time.Date(2026, 12, 15, 2, 15, 0, 0, time.UTC)
	run := func(fineSince time.Time) []Suspect {
		topo, probes := fixture()
		var ev []Evidence
		slow, quick := 0, 0
		for _, tk := range Plan(topo, probes, "a") {
			if tk.Trace {
				continue
			}
			v := Verdict{State: OK, Loss: -1, Latency: -1, Base: 10, Med: 10, Tol: 1}
			if through(tk, "uplink:b") {
				if tk.Kind == KMesh || tk.Kind == KAnchor {
					v.FineSince = fineSince
					quick++
				} else {
					v = Verdict{State: Down, Last: t0}
					slow++
				}
			}
			ev = append(ev, Evidence{Key: tk.Key(), Path: tk.Path, Verdict: v})
		}
		if slow < 2 || quick == 0 {
			t.Fatalf("fixture: %d slow, %d quick paths through uplink:b", slow, quick)
		}
		return Diagnose(ev)
	}
	got := run(t0.Add(time.Minute))
	only(t, got, PDown, "uplink:b")
	for _, s := range run(time.Time{}) {
		if s.Kind == PDown && slices.Contains(s.Components, "uplink:b") {
			t.Fatalf("paths fine for long must rule the uplink out, got %+v", s)
		}
	}
}

func TestFineSince(t *testing.T) {
	t0 := time.Date(2026, 12, 15, 2, 0, 0, 0, time.UTC)
	h := &history{EverOK: true}
	for i, ok := range []bool{true, true, false, false, false, true, false, true} {
		h.Ring = append(h.Ring, obs{T: t0.Add(time.Duration(i) * time.Minute), OK: ok, Med: 5, Sent: 1, Recv: map[bool]int{true: 1}[ok]})
	}
	v := h.judge("ping", 60, t0.Add(8*time.Minute))
	if v.State != OK || !v.FineSince.Equal(t0.Add(5*time.Minute)) {
		t.Fatalf("want OK fine since 02:05, got %s %v", v.State, v.FineSince)
	}
	h.Ring = h.Ring[5:]
	if v := h.judge("ping", 60, t0.Add(8*time.Minute)); !v.FineSince.IsZero() {
		t.Fatalf("no outage in the results: want zero, got %v", v.FineSince)
	}
}
