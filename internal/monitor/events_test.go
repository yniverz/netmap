package monitor

import (
	"net/netip"
	"testing"
	"time"

	"github.com/yniverz/netmap/internal/checks"
)

func TestGroupEventsSiteOutage(t *testing.T) {
	m := New(Config{DataDir: t.TempDir(), Probes: map[string]string{"lake": "x"}})
	chk := func(id, target string, group ...string) *Check {
		return &Check{Spec: checks.Spec{ID: id, Target: target}, Name: id, Group: group}
	}
	m.checks = map[string]*Check{
		"pub:lake":        chk("pub:lake", "203.0.113.5", "Lake"),
		"peer:gw-lake":    chk("peer:gw-lake", "100.64.0.2", "Lake", "node1"),
		"ping:pbx":        chk("ping:pbx", "10.20.0.8", "Lake", "node1"),
		"ping:ha":         chk("ping:ha", "10.20.0.9", "Lake", "node1"),
		"be:svc":          {Spec: checks.Spec{ID: "be:svc", Target: "10.20.0.9"}, Name: "svc backend", Group: []string{"Lake"}, Layer: LayerBackend, Service: "s1"},
		"svc:svc":         {Spec: checks.Spec{ID: "svc:svc", Target: "svc.example.com"}, Name: "svc.example.com", Group: []string{"Web services", "example.com"}, Layer: LayerService, Service: "s1"},
		"peer:gw-hill":    chk("peer:gw-hill", "100.64.0.3", "Hill", "node9"),
		"ping:resolver":   chk("ping:resolver", "192.0.2.53", "Internet"),
		"ping:far":        chk("ping:far", "198.51.100.7", "Remote"),
		"peer:laptop":     chk("peer:laptop", "100.64.0.50", "Roaming clients"),
		"peer:laptop-two": chk("peer:laptop-two", "100.64.0.51", "Roaming clients"),
	}
	m.checks["peer:gw-lake"].peer = true
	m.checks["peer:gw-lake"].Node = "gw-lake"
	m.gateways = map[string]bool{"gw-lake": true}
	m.probeNets = map[string][]netip.Prefix{"lake": {netip.MustParsePrefix("10.20.0.0/16")}}
	t0 := time.Now().Add(-2 * time.Hour).Truncate(time.Minute)
	at := func(min int) time.Time { return t0.Add(time.Duration(min) * time.Minute) }
	inc := func(check, by, kind string, start, end int) Incident {
		in := Incident{Check: check, By: by, Name: check, Kind: kind, Start: at(start), End: at(end)}
		return in
	}
	past := []Incident{
		inc("pub:lake", Server, EvDown, 0, 4),
		inc("peer:gw-lake", Server, EvDown, 0, 4),
		inc("ping:pbx", Server, EvDown, 1, 4),
		inc("svc:svc", Server, EvDown, 1, 4),      // web service whose backend sits in Lake
		inc("peer:gw-hill", "lake", EvDown, 2, 4), // seen from the probe in Lake: its own uplink was down
		inc("trace:ping:resolver", "lake", EvRoute, 1, 1),
		inc("trace:ping:ha", Server, EvRoute, 4, 4),
		inc("ping:far", Server, EvLoss, 2, 5),         // unrelated, same time
		inc("ping:pbx", Server, EvLatency, 200, 205),  // hours later: not part of it
		inc("peer:laptop", Server, EvDown, -3000, 30), // days long; started long before
	}
	gone := inc("ping:old-name", Server, EvDown, 1, 4) // a check renamed since: its logged group keeps it in
	gone.Group = []string{"Lake"}
	past = append(past, gone)
	current := []Incident{}
	evs := m.groupEvents(current, past)
	if len(evs) != 1 {
		t.Fatalf("want 1 event, got %d: %+v", len(evs), evs)
	}
	var ev EventInfo
	for _, e := range evs {
		ev = e
	}
	if ev.Count != 8 || ev.Title != "Lake unreachable" || ev.Kinds[EvDown] != 6 || ev.Kinds[EvRoute] != 2 {
		t.Fatalf("event %+v", ev)
	}
	for _, in := range past {
		inEvent := in.Event == ev.ID
		want := !(in.Check == "ping:far" || in.Start.Equal(at(200)) || in.Check == "peer:laptop")
		if inEvent != want {
			t.Errorf("%s %s: in event %v, want %v", in.Check, in.Kind, inEvent, want)
		}
	}
	if len(ev.Runners) != 2 || ev.Sites[0] != "Lake" {
		t.Errorf("runners %v sites %v", ev.Runners, ev.Sites)
	}
}
