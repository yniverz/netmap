package monitor

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/yniverz/netmap/internal/checks"
	"github.com/yniverz/netmap/internal/model"
	"github.com/yniverz/netmap/internal/nbstatus"
	"github.com/yniverz/netmap/internal/overlay"
)

func TestDeriveAndProbe(t *testing.T) {
	m := New(Config{DataDir: t.TempDir(), LocalNets: []netip.Prefix{netip.MustParsePrefix("10.20.0.0/16")},
		Probes: map[string]string{"p1": "secret-token"}})
	md := &model.Model{
		Nodes: []*model.Node{
			{ID: "nas", Kind: "device", Label: "NAS", Address: "10.20.4.5"},
			{ID: "far", Kind: "device", Label: "remote", Address: "10.9.0.5"},
			{ID: "vps", Kind: "external", Label: "VPS", Address: "203.0.113.7"},
			{ID: "gw", Kind: "peer", Label: "gw", IP: "100.64.0.2", Connected: true},
			{ID: "laptop", Kind: "peer", Label: "laptop", IP: "100.64.0.3"},
			{ID: "chip", Kind: "service", Label: "wiki :3000", Endpoint: "10.20.4.9:3000"},
			{ID: "old", Kind: "device", Label: "stopped vm", Address: "10.20.4.6", Status: "stopped"},
			{ID: "lan", Kind: "subnet", Label: "lan", Address: "10.20.4.0"},
		},
		Services: []model.Service{{ID: "s1", Domain: "wiki.example.com", Enabled: true, Mode: "http"}},
	}
	ov := &overlay.Overlay{Checks: []overlay.Check{{Name: "Site B public", Kind: "tcp", Target: "site-b.example.com", Port: 443, Box: "far"}}}
	m.Derive(md, ov)
	want := map[string]string{"ping:nas": Server, "ping:far": Probe, "ping:vps": Server, "peer:gw": Probe,
		"peer:laptop": Probe, "tcp:chip": Server, "svc:wiki.example.com": Server, "extra:site-b-public": Server}
	plain := 0
	for _, c := range m.checks {
		if !c.Trace {
			plain++
		}
	}
	if plain != len(want) || m.checks["trace:ping:vps"] == nil {
		t.Errorf("checks = %d (+traces), want %d: %v", plain, len(want), keys(m.checks))
	}
	for id, r := range want {
		if c := m.checks[id]; c == nil || c.Runner != r {
			t.Errorf("%s: %+v, want runner %s", id, c, r)
		}
	}
	if m.ProbeName("wrong") != "" || m.ProbeName("secret-token") != "p1" {
		t.Fatal("probe token check")
	}
	tasks := m.ProbeTasks("p1", nil)
	if len(tasks) != 6 { // 3 checks + their traceroutes
		t.Fatalf("probe tasks = %v", tasks)
	}
	now := time.Now()
	n := m.ProbeResults("p1", []checks.Result{
		{Check: "peer:gw", Time: now, Sent: 5, Received: 5, Min: 1, Med: 2, Max: 3},
		{Check: "ping:far", Time: now.Add(48 * time.Hour), Sent: 5, Received: 0, Loss: 1},
		{Check: "ping:far", Time: now, Sent: 5, Received: 0, Loss: 1},
		{Check: "ping:far", Time: now, Sent: 5, Received: 0, Loss: 1},
		{Check: "ping:nas", Time: now, Sent: 5, Received: 5}, // a server check – ignored
	})
	if n != 4 {
		t.Fatalf("accepted %d results", n)
	}
	st := m.Status()
	if st.Nodes["gw"] != Up || st.Nodes["far"] != Down || st.Nodes["laptop"] != Offline || st.Nodes["nas"] != Unknown {
		t.Errorf("node states: %v", st.Nodes)
	}
	pts, _, err := m.Series("peer:gw", "p1", now.Add(-time.Hour), now.Add(time.Minute))
	if err != nil || len(pts) != 1 || pts[0].Med != 2 {
		t.Errorf("series: %v %+v", err, pts)
	}
	if _, _, err := m.Series("peer:gw", "intruder", now.Add(-time.Hour), now); err == nil {
		t.Error("unknown runner must be refused")
	}
}

func keys(m map[string]*Check) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

func TestMeshLocal(t *testing.T) {
	m := New(Config{DataDir: t.TempDir(), LocalNets: []netip.Prefix{netip.MustParsePrefix("10.20.0.0/16"), netip.MustParsePrefix("100.64.0.0/16")}})
	m.Derive(&model.Model{Nodes: []*model.Node{
		{ID: "gw", Kind: "peer", Label: "gw", IP: "100.64.0.2", Connected: true},
		{ID: "far", Kind: "device", Label: "remote", Address: "10.9.0.5"},
	}}, nil)
	if c := m.checks["peer:gw"]; c == nil || c.Runner != Server {
		t.Errorf("mesh in local nets: peer should be checked by the server: %+v", c)
	}
	if _, ok := m.checks["ping:far"]; ok {
		t.Error("unreachable address without probes should not be checked")
	}
}

func TestGroups(t *testing.T) {
	m := New(Config{DataDir: t.TempDir(), LocalNets: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}})
	md := &model.Model{
		Containers: []model.Container{{ID: "root"}, {ID: "s", Kind: "site", Label: "Site A", In: "root"}, {ID: "row", In: "s"},
			{ID: "h", Kind: "host", Label: "server1", In: "row"}},
		Nodes: []*model.Node{{ID: "vm", Kind: "device", Label: "vm", Address: "10.0.0.5", In: "h"},
			{ID: "gw", Kind: "device", Label: "gw", Address: "10.0.0.1", In: "s"}},
		Services: []model.Service{{ID: "svc1", Domain: "app.example.com", Enabled: true}},
	}
	m.Derive(md, &overlay.Overlay{Checks: []overlay.Check{{Name: "dns", Kind: "ping", Target: "192.0.2.53"}}})
	want := map[string]string{"ping:vm": "Site A/server1", "trace:ping:vm": "Site A/server1", "ping:gw": "Site A",
		"svc:app.example.com": "Web services/example.com", "extra:dns": "Internet"}
	for id, w := range want {
		c := m.checks[id]
		if c == nil {
			t.Errorf("%s missing", id)
			continue
		}
		if g := strings.Join(c.Group, "/"); g != w {
			t.Errorf("%s: group %q, want %q", id, g, w)
		}
	}
}

func TestServiceMonitorFalse(t *testing.T) {
	m := New(Config{DataDir: t.TempDir()})
	m.Derive(&model.Model{Services: []model.Service{
		{ID: "s1", Domain: "keep.example.com", Enabled: true},
		{ID: "s2", Domain: "skip.example.com", Enabled: true, NoMonitor: true},
	}}, nil)
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.checks["svc:keep.example.com"] == nil || m.checks["svc:skip.example.com"] != nil {
		t.Fatalf("checks: %v", m.checks)
	}
}

func TestUnderlayFollowsTheEndpoint(t *testing.T) {
	m := New(Config{DataDir: t.TempDir(), LocalNets: []netip.Prefix{netip.MustParsePrefix("100.64.0.0/16")}})
	md := &model.Model{Nodes: []*model.Node{{ID: "laptop", Kind: "peer", Label: "laptop", IP: "100.64.0.3", Connected: true}}}
	m.Derive(md, nil)
	if _, ok := m.checks["under:peer:laptop"]; ok {
		t.Fatal("no underlay check without NetBird status")
	}
	link := func(remote string) nbstatus.Snapshot {
		return nbstatus.Snapshot{Time: time.Now(), Links: map[string]nbstatus.Link{"100.64.0.3": {MeshIP: "100.64.0.3", Status: "Connected", Type: "P2P", Remote: remote}}}
	}
	m.SetLinks(link("[2001:db8:2::1]:51820"), nil)
	u := m.checks["under:peer:laptop"]
	if u == nil || u.Target != "2001:db8:2::1" || !u.Underlay || u.Runner != Server {
		t.Fatalf("underlay check: %+v", u)
	}
	m.Derive(md, nil) // a map refresh keeps it
	if m.checks["under:peer:laptop"] != u {
		t.Fatal("Derive dropped or rebuilt the underlay check")
	}
	route := func(target, hop string) checks.Route {
		return checks.Route{Check: u.ID, Runner: Server, Time: time.Now(), Target: target, Reached: true,
			Hops: []checks.Hop{{TTL: 1, IP: "10.0.0.1"}, {TTL: 2, IP: hop}, {TTL: 3, IP: target}}}
	}
	m.recordRoute(u, route("2001:db8:2::1", "2001:db8:9::1"))
	m.recordRoute(u, route("2001:db8:2::1", "2001:db8:9::2"))
	m.recordRoute(u, route("2001:db8:2::1", "2001:db8:9::2"))
	// the laptop moves: new endpoint, traced at once, its path is history right away
	m.SetLinks(link("198.51.100.20:4500"), nil)
	u2 := m.checks["under:peer:laptop"]
	if u2 == nil || u2.Target != "198.51.100.20" {
		t.Fatalf("moved: %+v", u2)
	}
	m.recordRoute(u2, route("198.51.100.20", "198.51.100.1"))
	info := m.Route("peer:laptop", Server)
	if info.Underlay == nil || len(info.Underlay.History) != 3 || info.Underlay.Current.Target != "198.51.100.20" || info.Link == nil {
		t.Fatalf("underlay info: %+v", info.Underlay)
	}
	if k := kinds(m); k != "" {
		t.Fatalf("underlay route changes must not be incidents: %s", k)
	}
	// idle: no tunnel, nothing to trace – the history stays readable
	m.SetLinks(nbstatus.Snapshot{Links: map[string]nbstatus.Link{"100.64.0.3": {MeshIP: "100.64.0.3", Status: "Idle"}}}, nil)
	if _, ok := m.checks["under:peer:laptop"]; ok {
		t.Fatal("idle peer still traced")
	}
	if info := m.Route("peer:laptop", Server); info.Underlay == nil || len(info.Underlay.History) != 3 {
		t.Fatal("history lost")
	}
	var st CheckStatus
	for _, c := range m.Status().Checks {
		if c.ID == "peer:laptop" {
			st = c
		}
	}
	if st.Link == nil || st.Link.Status != "Idle" {
		t.Fatalf("status link: %+v", st.Link)
	}
}
