package monitor

import (
	"testing"
	"time"

	"github.com/yniverz/netmap/internal/checks"
)

func TestIncidents(t *testing.T) {
	m, _ := newTest(t)
	clock := time.Now().Add(-time.Hour) // one result per minute, like the real scheduler
	next := func() time.Time { clock = clock.Add(time.Minute); return clock }
	failAt := func() checks.Result {
		return checks.Result{Check: "ping:a", Runner: Server, Time: next(), Sent: 5, Loss: 1}
	}
	okAt := func() checks.Result {
		return checks.Result{Check: "ping:a", Runner: Server, Time: next(), Sent: 5, Received: 5, Min: 9, Med: 10, Max: 11}
	}
	for i := 0; i < 3; i++ {
		m.record(failAt())
	}
	inc := m.Incidents("", 0, time.Time{})
	if len(inc.Current) != 1 || inc.Current[0].Kind != EvDown || !inc.Current[0].Open || len(inc.Past) != 0 {
		t.Fatalf("while down: %+v", inc)
	}
	for i := 0; i < 2; i++ {
		m.record(okAt())
	}
	inc = m.Incidents("", 0, time.Time{})
	if len(inc.Current) != 0 || len(inc.Past) != 1 || inc.Past[0].Open || inc.Past[0].End.IsZero() || inc.Past[0].EndMsg == "" {
		t.Fatalf("after recovery: %+v", inc)
	}
	// second outage, then the check disappears from the map: open in the log, but over
	for i := 0; i < 3; i++ {
		m.record(failAt())
	}
	m.mu.Lock()
	delete(m.checks, "ping:a")
	m.mu.Unlock()
	inc = m.Incidents("", 0, time.Time{})
	if len(inc.Current) != 0 || len(inc.Past) != 2 || !inc.Past[0].Cleared {
		t.Fatalf("after removal: %+v", inc)
	}
	if one := m.Incidents("", 1, time.Time{}); len(one.Past) != 1 || !one.More {
		t.Fatalf("limit: %+v", one)
	}
	if other := m.Incidents("ping:zzz", 0, time.Time{}); len(other.Past)+len(other.Current) != 0 {
		t.Fatalf("filter by check: %+v", other)
	}
}

func TestOfflinePeerClosesDown(t *testing.T) {
	m, _ := newTest(t)
	now := time.Now()
	m.mu.Lock()
	m.checks["peer:x"] = &Check{Spec: checks.Spec{ID: "peer:x", Kind: checks.Ping, Target: "100.64.0.9", Interval: 60}, Name: "x", peer: true, online: true}
	m.mu.Unlock()
	for i := 0; i < 3; i++ {
		m.record(checks.Result{Check: "peer:x", Runner: Server, Time: now, Sent: 5, Loss: 1})
	}
	if inc := m.Incidents("peer:x", 0, time.Time{}); len(inc.Current) != 1 {
		t.Fatalf("expected an open down: %+v", inc)
	}
	m.mu.Lock()
	m.checks["peer:x"].online = false // NetBird says it left; no more results arrive
	m.mu.Unlock()
	if inc := m.Incidents("peer:x", 0, time.Time{}); len(inc.Current) != 0 || len(inc.Past) != 1 || !inc.Past[0].Cleared {
		t.Fatalf("offline peer must not keep an open down: %+v", inc)
	}
}
