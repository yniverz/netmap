package monitor

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/yniverz/netmap/internal/checks"
	"github.com/yniverz/netmap/internal/model"
)

func mirrorSetup(t *testing.T) (*Monitor, *fakeNotifier) {
	fn := &fakeNotifier{}
	m := New(Config{DataDir: t.TempDir(), Notifier: fn, Probes: map[string]string{"fra": strings.Repeat("x", 24)}, Mirror: []string{"fra"},
		LocalNets: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10")}})
	m.Derive(&model.Model{Nodes: []*model.Node{
		{ID: "site", Kind: "external", Label: "Site", Address: "203.0.113.5"},
		{ID: "nas", Kind: "device", Label: "NAS", Address: "10.0.4.20"},
		{ID: "gw", Kind: "peer", Label: "gw", IP: "100.64.0.2", OS: "Debian", Connected: true},
		{ID: "ka-web", Kind: "service", Label: "ka web", Endpoint: "10.1.1.5:8080"},   // in the probe's own LAN
		{ID: "stg-web", Kind: "service", Label: "stg web", Endpoint: "10.0.4.9:9000"}, // another site's LAN
	}}, nil)
	return m, fn
}

func TestMirrorTasks(t *testing.T) {
	m, _ := mirrorSetup(t)
	got := map[string]checks.Spec{}
	probeLAN := []netip.Prefix{netip.MustParsePrefix("10.1.0.0/16")}
	for _, s := range m.ProbeTasks("fra", probeLAN) {
		got[s.ID] = s
	}
	for _, id := range []string{"ping:site", "trace:ping:site", "peer:gw", "ping:nas", "trace:ping:nas", "tcp:ka-web"} {
		s, ok := got[id]
		if !ok {
			t.Fatalf("mirror probe repeats %s (public / mesh): %v", id, got)
		}
		if s.Slot < 1 || s.Slot > s.Interval {
			t.Errorf("%s: slot %d, want 1..%d", id, s.Slot, s.Interval)
		}
	}
	if _, ok := got["tcp:stg-web"]; ok {
		t.Error("TCP to another site's LAN stays with netmap (would need a policy per backend)")
	}
	// the slot is half an interval after the server's next run
	m.mu.Lock()
	next := time.Unix(1_000_020, 0) // second 20 of its minute (1_000_020 % 60 == 0 → 0+20)
	m.nextRun["ping:site"] = next
	slot := m.slotFor(m.checks["ping:site"], time.Now())
	m.mu.Unlock()
	if want := int((next.Unix()+30)%60) + 1; slot != want {
		t.Errorf("slot %d, want %d", slot, want)
	}
	if n := m.ProbeResults("fra", []checks.Result{{Check: "ping:site", Sent: 5, Received: 5, Med: 9}, {Check: "tcp:ka-web", Sent: 3, Received: 3}, {Check: "tcp:stg-web", Sent: 3, Received: 3}}); n != 2 {
		t.Errorf("accepted %d results, want 2 (mirrored only)", n)
	}
}

func TestMirrorStatusAndCombinedAlerts(t *testing.T) {
	m, fn := mirrorSetup(t)
	now := time.Now().Add(-4 * time.Minute)
	fail := func(by string) {
		m.record(checks.Result{Check: "ping:site", Runner: by, Time: now, Sent: 5, Loss: 1, Error: "no reply"})
	}
	ok := func(by string) {
		m.record(checks.Result{Check: "ping:site", Runner: by, Time: now, Sent: 5, Received: 5, Min: 9, Med: 10, Max: 11})
	}
	ok(Server)
	ok("fra")
	// the probe loses it first, then netmap: netmap's message says the probe sees it too, the probe's own is no news
	for i := 0; i < 3; i++ {
		fail("fra")
		now = now.Add(30 * time.Second)
		fail(Server)
		now = now.Add(30 * time.Second)
	}
	var downs []Event
	for _, e := range m.Events("ping:site", 20, 0) {
		if e.Kind == EvDown {
			downs = append(downs, e)
		}
	}
	if len(downs) != 2 {
		t.Fatalf("one down per runner, got %d", len(downs))
	}
	m.mu.Lock()
	batch := m.pending
	m.pending = nil
	m.mu.Unlock()
	if len(batch) != 1 || batch[0].By != "fra" {
		t.Fatalf("the first down (the probe's) is sent, netmap's – which only says the probe sees it too – is not: %+v", batch)
	}
	// probe first, netmap second: netmap's event names the probe as failing, but the probe's message came first
	fn.msgs = nil
	m.notifier.Send(t.Context(), m.formatEvents(batch))
	if !strings.Contains(fn.msgs[0], "(from fra)") {
		t.Errorf("message: %q", fn.msgs[0])
	}
	st := m.Status()
	var server, probe *CheckStatus
	for i := range st.Checks {
		if st.Checks[i].ID == "ping:site" {
			if st.Checks[i].By == Server {
				server = &st.Checks[i]
			} else {
				probe = &st.Checks[i]
			}
		}
	}
	if server == nil || probe == nil || !probe.Mirror || server.Mirror || probe.State != Down {
		t.Fatalf("one row per runner, the probe's marked mirror: %+v %+v", server, probe)
	}
}

func TestMirrorOthersText(t *testing.T) {
	e := Event{Kind: EvDown, Others: map[string]string{"fra": "ok", "ams": "failing"}}
	if got := othersText(e); got != " – also seen from ams; fra still reaches it" {
		t.Errorf("down: %q", got)
	}
	if got := othersText(Event{Kind: EvUp, Others: map[string]string{Server: "failing"}}); got != " – netmap still sees it down" {
		t.Errorf("up: %q", got)
	}
}

func TestProbeWatchdog(t *testing.T) {
	m, _ := mirrorSetup(t)
	now := time.Now()
	m.mu.Lock()
	m.probes["fra"] = now.Add(-11 * time.Minute)
	m.watchProbes(now)
	m.mu.Unlock()
	if in := m.Incidents("", 10, time.Time{}); len(in.Current) != 1 || in.Current[0].Check != "probe:fra" {
		t.Fatalf("a silent probe is an open incident: %+v", in.Current)
	}
	m.mu.Lock()
	m.probes["fra"] = now
	m.watchProbes(now)
	m.mu.Unlock()
	if k := kinds(m); k != "down,up" {
		t.Errorf("reporting again closes it: %q", k)
	}
}

// a backend netmap may not reach (no policy) in the network a probe sits in: that probe checks it
func TestBackendHandedToProbeInItsLAN(t *testing.T) {
	old := interfaceAddrs
	interfaceAddrs = func() []netip.Prefix {
		return []netip.Prefix{netip.MustParsePrefix("10.20.4.30/24"), netip.MustParsePrefix("100.64.0.9/16")}
	}
	t.Cleanup(func() { interfaceAddrs = old })
	m := New(Config{DataDir: t.TempDir(), Probes: map[string]string{"ka": strings.Repeat("x", 24), "other": strings.Repeat("y", 24)}, Mirror: []string{"ka"},
		LocalNets: []netip.Prefix{netip.MustParsePrefix("10.20.0.0/16"), netip.MustParsePrefix("10.30.0.0/16"), netip.MustParsePrefix("100.64.0.0/16")}})
	md := servicesModel()                                                     // pbx.example.com → 10.30.1.82:80: no policy lets netmap reach it
	m.ProbeTasks("ka", []netip.Prefix{netip.MustParsePrefix("10.30.0.0/16")}) // the probe tells where it sits
	m.Derive(md, nil)
	be := m.checks["be:pbx.example.com@10.30.1.82:80"]
	if be != nil && be.Runner != Probe {
		be = nil
	}
	if be == nil {
		t.Fatalf("a backend in the probe's network becomes a probe check; unchecked: %+v", m.unchecked)
	}
	ids := func(p string) map[string]bool {
		out := map[string]bool{}
		for _, s := range m.ProbeTasks(p, []netip.Prefix{netip.MustParsePrefix("10.30.0.0/16")}) {
			out[s.ID] = true
		}
		return out
	}
	if !ids("ka")[be.ID] || ids("other")[be.ID] {
		t.Error("only the probe in that network gets it")
	}
	if n := m.ProbeResults("other", []checks.Result{{Check: be.ID, Sent: 1, Received: 1}}); n != 0 {
		t.Error("results from another probe are refused")
	}
}
