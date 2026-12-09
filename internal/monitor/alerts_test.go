package monitor

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yniverz/netmap/internal/checks"
	"github.com/yniverz/netmap/internal/model"
	"github.com/yniverz/netmap/internal/tsdb"
)

type fakeNotifier struct {
	mu   sync.Mutex
	msgs []string
}

func (f *fakeNotifier) Name() string { return "fake" }
func (f *fakeNotifier) Send(_ context.Context, s string) error {
	f.mu.Lock()
	f.msgs = append(f.msgs, s)
	f.mu.Unlock()
	return nil
}

func newTest(t *testing.T) (*Monitor, *fakeNotifier) {
	fn := &fakeNotifier{}
	m := New(Config{DataDir: t.TempDir(), Notifier: fn, PublicURL: "https://netmap.example.com"})
	m.Derive(&model.Model{Nodes: []*model.Node{{ID: "a", Kind: "external", Label: "Site A", Address: "203.0.113.5"}}}, nil)
	return m, fn
}

func kinds(m *Monitor) string {
	var k []string
	for _, e := range m.Events("", 100, 0) {
		k = append([]string{e.Kind}, k...)
	}
	return strings.Join(k, ",")
}

func TestDownUpDebounce(t *testing.T) {
	m, _ := newTest(t)
	now := time.Now()
	res := func(ok bool) checks.Result {
		r := checks.Result{Check: "ping:a", Runner: Server, Time: now, Sent: 5}
		if ok {
			r.Received, r.Med, r.Min, r.Max = 5, 10, 9, 11
		} else {
			r.Loss = 1
		}
		return r
	}
	m.record(res(false))
	m.record(res(false))
	if kinds(m) != "" {
		t.Fatalf("two failures must not alert yet: %s", kinds(m))
	}
	if st := m.Status(); st.Checks[0].State != Degraded {
		t.Errorf("unconfirmed failure = degraded, got %s", st.Checks[0].State)
	}
	m.record(res(false))
	m.record(res(true))
	m.record(res(true))
	if kinds(m) != "down,up" {
		t.Fatalf("events = %s", kinds(m))
	}
	if e := m.Events("", 1, 0)[0]; !strings.Contains(e.Message, "up again") {
		t.Errorf("up message: %q", e.Message)
	}
	// restart keeps the event log
	m2 := New(Config{DataDir: m.cfg.DataDir})
	if len(m2.Events("", 10, 0)) != 2 {
		t.Error("events should survive a restart")
	}
}

func TestLatencyJump(t *testing.T) {
	m, _ := newTest(t)
	k := key{"ping:a", Server}
	m.mu.Lock()
	s := m.seriesFor(k)
	m.mu.Unlock()
	now := time.Now()
	for i := 30; i < 600; i += 5 { // normal: ~10 ms over the last 10 h
		s.Add(tsdb.Sample{Time: now.Add(-time.Duration(i) * time.Minute), OK: true, Min: 9, Med: 10, Max: 12})
	}
	for i := 0; i < 4; i++ {
		m.record(checks.Result{Check: "ping:a", Runner: Server, Time: now, Sent: 5, Received: 5, Min: 60, Med: 80, Max: 90})
	}
	if !strings.Contains(kinds(m), "latency") {
		t.Fatalf("expected a latency event, got %q", kinds(m))
	}
	if e := m.Events("", 1, 0)[0]; !strings.Contains(e.Message, "normal 10.0 ms") {
		t.Errorf("message: %q", e.Message)
	}
	for i := 0; i < 4; i++ {
		m.record(checks.Result{Check: "ping:a", Runner: Server, Time: now, Sent: 5, Received: 5, Min: 9, Med: 11, Max: 12})
	}
	if !strings.HasSuffix(kinds(m), "latency,latency_ok") {
		t.Errorf("expected recovery, got %q", kinds(m))
	}
}

// "no latency alerts" (laptops, phones) switches off the latency-high alert too, and closes an open one
func TestNoLatencyAlerts(t *testing.T) {
	m, _ := newTest(t)
	k := key{"ping:a", Server}
	m.mu.Lock()
	s := m.seriesFor(k)
	m.mu.Unlock()
	now := time.Now()
	for i := 30; i < 600; i += 5 {
		s.Add(tsdb.Sample{Time: now.Add(-time.Duration(i) * time.Minute), OK: true, Min: 9, Med: 10, Max: 12})
	}
	slow := checks.Result{Check: "ping:a", Runner: Server, Time: now, Sent: 5, Received: 5, Min: 60, Med: 80, Max: 90}
	for i := 0; i < 4; i++ {
		m.record(slow)
	}
	if kinds(m) != "latency" {
		t.Fatalf("expected a latency event, got %q", kinds(m))
	}
	m.mu.Lock()
	m.settings.Checks = map[string]*CheckSettings{"ping:a": {Rules: Rules{NoAnomaly: ptr(true)}}}
	m.mu.Unlock()
	for i := 0; i < 6; i++ {
		m.record(slow)
	}
	if kinds(m) != "latency,latency_ok" {
		t.Errorf("switched off: the open incident closes once and nothing new opens, got %q", kinds(m))
	}
}

func TestRouteChangeConfirmed(t *testing.T) {
	m, _ := newTest(t)
	c := m.checks["trace:ping:a"]
	if c == nil {
		t.Fatal("no trace companion")
	}
	r := func(hop string) checks.Route {
		return checks.Route{Check: c.ID, Runner: Server, Time: time.Now(), Reached: true,
			Hops: []checks.Hop{{TTL: 1, IP: "10.0.0.1"}, {TTL: 2, IP: hop}, {TTL: 3, IP: "203.0.113.5"}}}
	}
	m.recordRoute(c, r("192.0.2.1"))
	m.recordRoute(c, r("192.0.2.1"))
	m.recordRoute(c, r("192.0.2.9")) // once: maybe load balancing
	m.recordRoute(c, r("192.0.2.1"))
	if kinds(m) != "" {
		t.Fatalf("a single deviation must not alert: %s", kinds(m))
	}
	m.recordRoute(c, r("192.0.2.9"))
	m.recordRoute(c, r("192.0.2.9"))
	if kinds(m) != "route" {
		t.Fatalf("events = %s", kinds(m))
	}
	info := m.Route("ping:a", Server)
	if len(info.History) != 2 || info.Current.Hops[1].IP != "192.0.2.9" {
		t.Errorf("history = %+v", info)
	}
}

// "no route alerts": the new route is recorded, but no incident
func TestNoRouteAlerts(t *testing.T) {
	m, _ := newTest(t)
	m.settings.Checks = map[string]*CheckSettings{"ping:a": {Rules: Rules{NoRoute: ptr(true)}}}
	c := m.checks["trace:ping:a"]
	r := func(hop string) checks.Route {
		return checks.Route{Check: c.ID, Runner: Server, Time: time.Now(), Reached: true,
			Hops: []checks.Hop{{TTL: 1, IP: "10.0.0.1"}, {TTL: 2, IP: hop}, {TTL: 3, IP: "203.0.113.5"}}}
	}
	for _, h := range []string{"192.0.2.1", "192.0.2.9", "192.0.2.9", "192.0.2.9"} {
		m.recordRoute(c, r(h))
	}
	if k := kinds(m); k != "" {
		t.Errorf("no route incident, got %q", k)
	}
	if info := m.Route("ping:a", Server); len(info.History) != 2 {
		t.Errorf("the change is still in the history: %+v", info.History)
	}
}

func TestNotifyBatchAndMute(t *testing.T) {
	m, fn := newTest(t)
	m.mu.Lock()
	m.appendEvent(Event{Check: "ping:a", By: Server, Name: "Site A", Kind: EvDown, Problem: true, Message: "Site A is down"})
	m.appendEvent(Event{Check: "ping:a", By: Server, Name: "Site A", Kind: EvLatencyOK, Message: "fine"}) // not notified by default
	m.mu.Unlock()
	m.Mute("ping:a", time.Hour)
	m.mu.Lock()
	m.appendEvent(Event{Check: "ping:a", By: Server, Name: "Site A", Kind: EvDown, Problem: true, Message: "muted"})
	batch := m.pending
	m.pending = nil
	m.mu.Unlock()
	if len(batch) != 1 {
		t.Fatalf("pending = %d, want 1 (latency_ok off by default, the third muted)", len(batch))
	}
	m.notifier.Send(context.Background(), m.formatEvents(batch))
	if len(fn.msgs) != 1 || !strings.Contains(fn.msgs[0], "Site A is down") || !strings.Contains(fn.msgs[0], "/monitor#") {
		t.Errorf("message = %q", fn.msgs)
	}
	// plain text, one link at the end: straight to the check, the incident shaded from its start
	if want := fmt.Sprintf(`Site A is down
<a href="https://netmap.example.com/monitor#checks/ping:a%%7Cserver?at=%d">open the monitoring view</a>`, batch[0].Time.UnixMilli()); !strings.Contains(fn.msgs[0], want) || strings.Count(fn.msgs[0], "<a ") != 1 {
		t.Errorf("message = %q, want %s", fn.msgs[0], want)
	}
	// several checks in one message: the incidents tab
	if l := m.batchLink([]Event{batch[0], {Check: "ping:b", By: Server, Kind: EvDown}}); !strings.HasSuffix(l, "/monitor#incidents") {
		t.Errorf("batch link = %s", l)
	}
	// a recovery links to the whole incident: from the event that opened it to the recovery
	m.mu.Lock()
	opened := m.events[len(m.events)-1].Time // the latest "down" opened the incident
	m.mu.Unlock()
	up := Event{Check: "ping:a", By: Server, Name: "Site A", Kind: EvUp, Time: opened.Add(time.Minute)}
	if l := m.eventLink(up); !strings.HasSuffix(l, fmt.Sprintf("?at=%d&end=%d", opened.UnixMilli(), up.Time.UnixMilli())) {
		t.Errorf("recovery link = %s", l)
	}
	if l := m.eventLink(Event{Check: groupCheck, By: Server, Kind: EvGroup, Time: up.Time}); !strings.Contains(l, "/monitor#incidents?at=") {
		t.Errorf("group link = %s", l)
	}
	st := m.Settings()
	if st.Checks["ping:a"] == nil || st.Checks["ping:a"].MuteUntil.IsZero() {
		t.Error("mute should be saved in the settings")
	}
}

func TestTelegramSendHidesToken(t *testing.T) {
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.URL.Path
		if strings.Contains(r.URL.Path, "bad") {
			http.Error(w, `{"ok":false,"description":"Unauthorized"}`, 401)
			return
		}
		w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()
	tg := &Telegram{Token: "123:good", ChatID: "42", api: srv.URL}
	if err := tg.Send(context.Background(), "hi"); err != nil || got != "/bot123:good/sendMessage" {
		t.Fatalf("send: %v path=%s", err, got)
	}
	bad := &Telegram{Token: "123:bad-secret", ChatID: "42", api: srv.URL}
	err := bad.Send(context.Background(), "hi")
	if err == nil || strings.Contains(err.Error(), "bad-secret") {
		t.Errorf("error must not contain the token: %v", err)
	}
}

func TestOfflinePeerNoAlerts(t *testing.T) {
	m := New(Config{DataDir: t.TempDir(), LocalNets: []netip.Prefix{netip.MustParsePrefix("100.64.0.0/10")}})
	m.Derive(&model.Model{Nodes: []*model.Node{{ID: "lap", Kind: "peer", Label: "laptop", IP: "100.64.0.9", Connected: false}}}, nil)
	for i := 0; i < 5; i++ {
		m.record(checks.Result{Check: "peer:lap", Runner: Server, Time: time.Now(), Sent: 5, Loss: 1})
	}
	if k := kinds(m); k != "" {
		t.Fatalf("an offline peer must not raise events: %s", k)
	}
	st := m.Status()
	if st.Checks[0].State != Offline || len(st.Checks[0].Alerts) != 0 {
		t.Errorf("state %s alerts %v", st.Checks[0].State, st.Checks[0].Alerts)
	}
}

// latencyCase feeds hours of 10 ms history and then four results at med ms.
func latencyCase(t *testing.T, kind string, hours int, med float64) string {
	m, _ := newTest(t)
	id := kind + ":x"
	m.mu.Lock()
	m.checks[id] = &Check{Spec: checks.Spec{ID: id, Kind: kind, Target: "203.0.113.9", Interval: 60}, Name: "x"}
	s := m.seriesFor(key{id, Server})
	m.mu.Unlock()
	now := time.Now()
	for i := 20; i < hours*60; i += 5 {
		s.Add(tsdb.Sample{Time: now.Add(-time.Duration(i) * time.Minute), OK: true, Min: 9, Med: 10, Max: 12})
	}
	for i := 0; i < 4; i++ {
		m.record(checks.Result{Check: id, Runner: Server, Time: now, Sent: 1, Received: 1, Min: med, Med: med, Max: med})
	}
	return kinds(m)
}

func TestLatencyNeedsHistory(t *testing.T) {
	if k := latencyCase(t, checks.Ping, 1, 80); k != "" {
		t.Errorf("1 h of history must not alert yet, got %q", k)
	}
	if k := latencyCase(t, checks.Ping, 5, 80); k != "latency" {
		t.Errorf("5 h of history: expected latency, got %q", k)
	}
}

func TestLatencyHTTPMargin(t *testing.T) {
	if k := latencyCase(t, checks.HTTP, 5, 80); k != "" {
		t.Errorf("HTTPS +70 ms is within the 100 ms margin, got %q", k)
	}
	if k := latencyCase(t, checks.HTTP, 5, 150); k != "latency" {
		t.Errorf("HTTPS +140 ms: expected latency, got %q", k)
	}
}

func TestOneLostEchoIsNotDegraded(t *testing.T) {
	m, _ := newTest(t)
	now := time.Now()
	m.record(checks.Result{Check: "ping:a", Runner: Server, Time: now, Sent: 5, Received: 4, Loss: 0.2, Min: 9, Med: 10, Max: 12})
	var cs *CheckStatus
	for _, c := range m.Status().Checks {
		if c.ID == "ping:a" {
			cs = &c
		}
	}
	if cs == nil || cs.State != Up || !strings.Contains(cs.Reason, "1 of 5 echoes lost") {
		t.Fatalf("got %+v", cs)
	}
	m.record(checks.Result{Check: "ping:a", Runner: Server, Time: now, Sent: 5, Error: "timeout", Loss: 1})
	for _, c := range m.Status().Checks {
		if c.ID == "ping:a" && (c.State != Degraded || !strings.Contains(c.Reason, "1 of 3 failures before down")) {
			t.Fatalf("after a failed check: %s / %q", c.State, c.Reason)
		}
	}
}

func TestTraceIntervalSetting(t *testing.T) {
	m, _ := newTest(t)
	m.mu.Lock()
	tr := m.checks["trace:ping:a"]
	m.mu.Unlock()
	if tr == nil || tr.Interval != 120 {
		t.Fatalf("default trace interval: %+v", tr)
	}
	s := m.Settings()
	s.TraceInterval = 300
	if err := m.SetSettings(s); err != nil {
		t.Fatal(err)
	}
	m.mu.Lock()
	iv := m.checks["trace:ping:a"].Interval
	m.mu.Unlock()
	if iv != 300 {
		t.Fatalf("interval after change = %d", iv)
	}
	s.TraceInterval = 5 // below the minimum
	m.SetSettings(s)
	if got := m.Settings().TraceInterval; got != 120 {
		t.Fatalf("out-of-range value must fall back to the default, got %d", got)
	}
}

func TestIncidentsBackdatedToTheFirstMeasurement(t *testing.T) {
	m, _ := newTest(t)
	t0 := time.Now().Add(-time.Hour).Truncate(time.Minute)
	min := func(i int) time.Time { return t0.Add(time.Duration(i) * time.Minute) }
	fail := func(i int) checks.Result {
		return checks.Result{Check: "ping:a", Runner: Server, Time: min(i), Sent: 5, Loss: 1}
	}
	ok := func(i int, loss float64) checks.Result {
		rcv := 5 - int(loss*5)
		return checks.Result{Check: "ping:a", Runner: Server, Time: min(i), Sent: 5, Received: rcv, Loss: loss, Min: 9, Med: 10, Max: 11}
	}
	// down: failures at minutes 1–3 (fires at 3), back at 4–5 (fires at 5)
	m.record(ok(0, 0))
	for i := 1; i <= 3; i++ {
		m.record(fail(i))
	}
	for i := 4; i <= 5; i++ {
		m.record(ok(i, 0))
	}
	// loss: lossy from minute 10 (fires at 12 with 3 measurements), clean from minute 13
	for i := 6; i <= 9; i++ {
		m.record(ok(i, 0))
	}
	for i := 10; i <= 12; i++ {
		m.record(ok(i, 0.4))
	}
	for i := 13; i <= 20; i++ {
		m.record(ok(i, 0))
	}
	at := map[string]time.Time{}
	for _, e := range m.Events("", 100, 0) {
		at[e.Kind] = e.Time
	}
	want := map[string]time.Time{EvDown: min(1), EvUp: min(4), EvLoss: min(10)}
	for k, w := range want {
		if !at[k].Equal(w) {
			t.Errorf("%s stamped %s, want %s", k, at[k].Format("15:04"), w.Format("15:04"))
		}
	}
	if at[EvLossOK].IsZero() || at[EvLossOK].After(min(16)) {
		t.Errorf("loss_ok stamped %s, want the start of the loss-free stretch", at[EvLossOK].Format("15:04"))
	}
	if inc := m.Incidents("ping:a", 0, time.Time{}); len(inc.Past) < 1 {
		t.Fatalf("no incidents: %+v", inc)
	}
}

func TestRouteChangeStampedAtFirstTrace(t *testing.T) {
	m, _ := newTest(t)
	c := m.checks["trace:ping:a"]
	t0 := time.Now().Add(-time.Hour)
	r := func(i int, hop string) checks.Route {
		return checks.Route{Check: c.ID, Runner: Server, Time: t0.Add(time.Duration(i) * 2 * time.Minute), Reached: true,
			Hops: []checks.Hop{{TTL: 1, IP: "10.0.0.1"}, {TTL: 2, IP: hop}, {TTL: 3, IP: "203.0.113.5"}}}
	}
	m.recordRoute(c, r(0, "192.0.2.1"))
	m.recordRoute(c, r(1, "192.0.2.9")) // the new path shows up here …
	m.recordRoute(c, r(2, "192.0.2.9")) // … and is confirmed here
	e := m.Events("", 1, 0)[0]
	if e.Kind != EvRoute || !e.Time.Equal(r(1, "").Time.UTC()) {
		t.Fatalf("route change stamped %s, want the first trace with the new path %s", e.Time, r(1, "").Time.UTC())
	}
}

func TestRouteHistoryCleanup(t *testing.T) {
	t0 := time.Now().Add(-5 * time.Hour)
	good := checks.Route{Target: "100.90.51.187", Reached: true, Hops: []checks.Hop{{TTL: 1, IP: "100.90.51.187"}}}
	var junk []checks.Hop
	for i := 1; i <= 20; i++ {
		junk = append(junk, checks.Hop{TTL: i, IP: "100.90.59.4"})
	}
	bad := checks.Route{Target: "100.90.51.187", Hops: junk}
	h := cleanHistory([]RouteEntry{
		{From: t0, Until: t0.Add(time.Hour), Route: good},
		{From: t0.Add(time.Hour), Until: t0.Add(2 * time.Hour), Route: bad},
		{From: t0.Add(2 * time.Hour), Until: t0.Add(3 * time.Hour), Route: good},
	})
	if len(h) != 1 || !h[0].Until.Equal(t0.Add(3*time.Hour)) {
		t.Fatalf("history %+v", h)
	}
}

func TestNoRouteTrackingForOfflinePeers(t *testing.T) {
	m, _ := newTest(t)
	m.mu.Lock()
	m.checks["peer:x"] = &Check{Spec: checks.Spec{ID: "peer:x", Kind: checks.Ping, Target: "100.64.0.9"}, Name: "x", peer: true, online: false}
	tr := &Check{Spec: checks.Spec{ID: "trace:peer:x", Kind: checks.Trace, Target: "100.64.0.9"}, Name: "x", Trace: true}
	m.checks[tr.ID] = tr
	m.mu.Unlock()
	m.recordRoute(tr, checks.Route{Check: tr.ID, Runner: Server, Time: time.Now(), Hops: []checks.Hop{{TTL: 1, IP: "100.64.0.1"}}})
	if info := m.Route("peer:x", Server); len(info.History) != 0 {
		t.Fatalf("an offline peer must not get a route history: %+v", info)
	}
}

func TestHealth(t *testing.T) {
	m, _ := newTest(t)
	now := time.Now()
	m.started = now.Add(-time.Hour)
	if why := m.Health(now); len(why) != 1 || !strings.Contains(why[0], "no measurements") {
		t.Fatalf("nothing measured: %v", why)
	}
	m.record(checks.Result{Check: "ping:a", Runner: Server, Time: now, Sent: 5, Received: 5, Med: 1})
	if why := m.Health(now); len(why) != 0 {
		t.Fatalf("healthy: %v", why)
	}
	m.mu.Lock()
	m.notifyOK, m.notifyErrAt = now.Add(-time.Hour), now.Add(-time.Minute)
	m.mu.Unlock()
	if why := m.Health(now); len(why) != 1 || !strings.Contains(why[0], "notifications failing") {
		t.Fatalf("failing notifications: %v", why)
	}
}

// the log has a "down" open but the engine lost that state (older version, restart, reset): the first
// answers close it, so the incident doesn't run on until some later "up" (seen 2026-12-05)
func TestLogOnlyIncidentClosesWhenAnswering(t *testing.T) {
	m, _ := newTest(t)
	m.mu.Lock()
	m.appendEvent(Event{Check: "ping:a", By: Server, Name: "Site A", Kind: EvDown, Problem: true, Message: "Site A is down", Time: time.Now().Add(-48 * time.Hour)})
	m.appendEvent(Event{Check: "ping:a", By: Server, Name: "Site A", Kind: EvLatency, Problem: true, Message: "slow", Time: time.Now().Add(-47 * time.Hour)})
	m.mu.Unlock()
	ok := checks.Result{Check: "ping:a", Runner: Server, Time: time.Now(), Sent: 5, Received: 5, Min: 9, Med: 10, Max: 11}
	m.record(ok)
	if k := kinds(m); k != "down,latency,latency_ok" {
		t.Fatalf("one answer: latency closes (no normal level to judge), down waits for up_after: %q", k)
	}
	ok.Time = ok.Time.Add(time.Minute)
	m.record(ok)
	if k := kinds(m); k != "down,latency,latency_ok,up" {
		t.Fatalf("second answer: up, got %q", k)
	}
	if in := m.Incidents("ping:a", 10, time.Time{}); len(in.Current) != 0 || len(in.Past) != 2 || in.Past[0].End.IsZero() {
		t.Fatalf("both incidents over with an end: %+v", in)
	}
	m.record(ok)
	if k := kinds(m); k != "down,latency,latency_ok,up" {
		t.Errorf("closed once only, got %q", k)
	}
}
