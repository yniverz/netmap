package monitor

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/yniverz/netmap/internal/checks"
	"github.com/yniverz/netmap/internal/model"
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
	tasks := m.ProbeTasks("p1")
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
