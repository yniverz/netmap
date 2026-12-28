package model

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/yniverz/netmap/internal/netbird"
	"github.com/yniverz/netmap/internal/overlay"
	"github.com/yniverz/netmap/internal/proxmox"
)

// fixture: two sites, a gateway, a laptop, one resource, one service, one zone.
func fixture(t *testing.T) (*netbird.Snapshot, *overlay.Overlay) {
	t.Helper()
	snap := &netbird.Snapshot{FetchedAt: time.Unix(0, 0).UTC()}
	all := netbird.GroupRef{ID: "g-all", Name: "All"}
	gw := netbird.GroupRef{ID: "g-gw", Name: "gateways"}
	adm := netbird.GroupRef{ID: "g-adm", Name: "admins"}
	snap.Peers = []netbird.Peer{
		{ID: "p-gw", Name: "gw-a", IP: "100.64.0.2", Connected: true, Groups: []netbird.GroupRef{all, gw}},
		{ID: "p-lap", Name: "laptop", IP: "100.64.0.3", Groups: []netbird.GroupRef{all, adm}},
		{ID: "p-stray", Name: "stray", IP: "100.64.0.9", Groups: []netbird.GroupRef{all}},
	}
	snap.Groups = []netbird.Group{{ID: "g-all", Name: "All"}, {ID: "g-gw", Name: "gateways"}, {ID: "g-adm", Name: "admins"}, {ID: "g-lan", Name: "lan"}}
	snap.Networks = []netbird.Network{{ID: "n1", Name: "SiteA",
		RouterList:   []netbird.NetworkRouter{{ID: "r1", Peer: "p-gw", Enabled: true}},
		ResourceList: []netbird.NetworkResource{{ID: "res-srv", Name: "server", Address: "10.0.0.5/32", Type: "host", Enabled: true, Groups: []netbird.GroupRef{{ID: "g-lan", Name: "lan"}}}, {ID: "res-lost", Name: "lost", Address: "10.0.0.6/32", Type: "host", Enabled: true}},
	}}
	snap.Policies = []netbird.Policy{{ID: "pol", Name: "admins-to-lan", Enabled: true, Rules: []netbird.PolicyRule{{Enabled: true, Action: "accept", Protocol: "tcp", Ports: []string{"22"}, PortRanges: []netbird.PortRange{{Start: 8000, End: 8010}}, Sources: []netbird.GroupRef{adm}, Destinations: []netbird.GroupRef{{ID: "g-lan", Name: "lan"}}}}}}
	snap.Routes = []netbird.Route{{ID: "rt", NetworkID: "exit", Network: "0.0.0.0/0", Enabled: true, Peer: "p-gw", Groups: []string{"g-adm"}}}
	var svc netbird.Service
	svc.ID, svc.Domain, svc.Enabled = "s1", "app.example.com", true
	svc.Meta.Status = "active"
	svc.Targets = []netbird.ServiceTarget{{Enabled: true, TargetID: "res-srv", TargetType: "host", Host: "10.0.0.5", Port: 0, Protocol: "https"}}
	snap.Services = []netbird.Service{svc}
	snap.Zones = []netbird.Zone{{ID: "z", Name: "example.com", Enabled: true, DistributionGroups: []string{"g-all"}, Records: []netbird.DNSRecord{
		{Name: "*.example.com", Type: "CNAME", Content: "srv.example.com"}, {Name: "srv.example.com", Type: "A", Content: "10.0.0.5"}}}}
	ov, err := overlay.Parse([]byte(`
internet: net
map:
  dir: row
  children:
    - {id: net, label: Internet, kind: external}
    - id: site
      label: Site A
      style: site
      children:
        - {peer: gw-a}
        - {id: srv, label: Server, address: 10.0.0.5, children: [{id: web, label: web, kind: service, endpoints: ["10.0.0.5:443"]}]}
    - {peer: laptop}
    - {peer: ghost}
flows:
  - name: f
    hops: [[net, gw-a, public], [gw-a, nowhere]]
`))
	if err != nil {
		t.Fatal(err)
	}
	return snap, ov
}

func TestBuild(t *testing.T) {
	snap, ov := fixture(t)
	m := Build(snap, ov, nil)
	byID := map[string]*Node{}
	for _, n := range m.Nodes {
		byID[n.ID] = n
	}
	if n := byID["gw-a"]; n == nil || n.Kind != "peer" || !n.Connected || n.In != "site" {
		t.Fatalf("gw-a not placed as connected peer in site: %+v", n)
	}
	if n := byID["ghost"]; n == nil || !n.Missing {
		t.Fatal("overlay peer missing in NetBird should be marked")
	}
	if n := byID["stray"]; n == nil || !n.Unplaced {
		t.Fatal("peer without overlay box should be auto-placed")
	}
	if n := byID["lost"]; n == nil || !n.Unplaced {
		t.Fatal("resource without overlay box should be auto-placed")
	}
	if got := m.Networks[0].Resources[0].Node; got != "srv" {
		t.Fatalf("resource mapped to %q, want srv", got)
	}
	if got := m.Networks[0].Routers; len(got) != 1 || got[0] != "gw-a" {
		t.Fatalf("routers = %v", got)
	}
	if r := m.Policies[0].Rules[0]; r.Ports != "22, 8000-8010" || r.Src[0] != "admins" {
		t.Fatalf("rule = %+v", r)
	}
	if rt := m.Routes[0]; !rt.Exit || rt.Peers[0] != "gw-a" || rt.Dist[0] != "admins" {
		t.Fatalf("route = %+v", rt)
	}
	// port 0 + https = 443 -> the more specific endpoint wins over the resource box
	if tg := m.Services[0].Targets[0]; tg.Node != "web" || tg.Port != 443 || tg.Network != "n1" {
		t.Fatalf("target = %+v", tg)
	}
	if m.Services[0].Auth != "none" {
		t.Fatalf("auth = %s", m.Services[0].Auth)
	}
	for _, r := range m.Zones[0].Records {
		if r.Node != "srv" {
			t.Fatalf("record %s resolved to %q, want srv", r.Name, r.Node)
		}
	}
	if len(m.Flows[0].Segs) != 1 {
		t.Fatalf("flow with unknown hop should keep only valid hops: %v", m.Flows[0].Segs)
	}
	var warns []string
	for _, f := range m.Findings {
		warns = append(warns, f.Text)
	}
	joined := strings.Join(warns, "\n")
	for _, want := range []string{"ghost", "stray", "nowhere", "access-control group"} {
		if !strings.Contains(joined, want) {
			t.Errorf("findings miss %q:\n%s", want, joined)
		}
	}
	for _, n := range m.Nodes {
		if n.W <= 0 || n.H <= 0 {
			t.Errorf("node %s has no size", n.ID)
		}
	}
	b, _ := json.Marshal(m)
	if strings.Contains(string(b), ":null") {
		t.Errorf("model JSON contains null lists")
	}
}

func TestAutoPlacement(t *testing.T) {
	addr := func(cidrs ...string) (out []struct {
		NetIP string `json:"net_ip"`
	}) {
		for _, c := range cidrs {
			out = append(out, struct {
				NetIP string `json:"net_ip"`
			}{c})
		}
		return
	}
	snap := &netbird.Snapshot{}
	snap.Peers = []netbird.Peer{
		{ID: "p-gw", Name: "gw-new"},                                             // router of N1, not in the overlay
		{ID: "p-box", Name: "box", NetworkAddresses: addr("10.0.0.50/24")},       // LAN address in N1's subnet
		{ID: "p-far", Name: "far", NetworkAddresses: addr("192.0.2.5/24")},       // nowhere
		{ID: "p-gw2", Name: "gw-other"},                                          // router of N2, nothing placed
		{ID: "p-lan2", Name: "lan2-host", NetworkAddresses: addr("10.9.0.7/16")}, // in N2's (unplaced) subnet
	}
	snap.Networks = []netbird.Network{
		{ID: "n1", Name: "N1", RouterList: []netbird.NetworkRouter{{Peer: "p-gw", Enabled: true}},
			ResourceList: []netbird.NetworkResource{{ID: "r1", Name: "lan", Address: "10.0.0.0/24", Type: "subnet", Enabled: true}}},
		{ID: "n2", Name: "N2", RouterList: []netbird.NetworkRouter{{Peer: "p-gw2", Enabled: true}},
			ResourceList: []netbird.NetworkResource{{ID: "r2", Name: "lan2", Address: "10.9.0.0/16", Type: "subnet", Enabled: true}}},
	}
	ov, err := overlay.Parse([]byte(`
map:
  id: a
  label: Site A
  style: site
  children:
    - id: hv
      label: hypervisor
      style: host
      children:
        - {id: lan, label: LAN, kind: subnet, resources: [lan]}
`))
	if err != nil {
		t.Fatal(err)
	}
	m := Build(snap, ov, nil)
	in := map[string]*Node{}
	for _, n := range m.Nodes {
		in[n.Label] = n
	}
	if n := in["gw-new"]; n.In != "a" || n.AutoPlaced == "" {
		t.Errorf("router should go to the site of its network's resources: in=%q why=%q", n.In, n.AutoPlaced)
	}
	if n := in["box"]; n.In != "a" || !strings.Contains(n.AutoPlaced, "10.0.0.50") {
		t.Errorf("peer in a placed subnet should go to its site: in=%q why=%q", n.In, n.AutoPlaced)
	}
	if n := in["far"]; !n.Unplaced {
		t.Errorf("peer without a rule should stay unplaced: %+v", n)
	}
	gw2, lan2 := in["gw-other"], in["lan2-host"]
	if gw2.Unplaced || gw2.AutoPlaced == "" || lan2.AutoPlaced == "" {
		t.Fatalf("N2 peers should be auto-placed: %+v / %+v", gw2, lan2)
	}
	parent := func(id string) string {
		for _, c := range m.Containers {
			if c.ID == id {
				return c.In
			}
		}
		return ""
	}
	if parent(gw2.In) != parent(lan2.In) || !strings.HasPrefix(parent(gw2.In), "auto-n2") {
		t.Errorf("N2 router and LAN peer should share the network's auto box: %q / %q", parent(gw2.In), parent(lan2.In))
	}
}

func TestPolicyPortsHitEndpoints(t *testing.T) {
	snap, ov := fixture(t)
	snap.Policies = append(snap.Policies, netbird.Policy{ID: "web", Name: "web", Enabled: true, Rules: []netbird.PolicyRule{
		{Enabled: true, Protocol: "tcp", PortRanges: []netbird.PortRange{{Start: 440, End: 450}}, Sources: []netbird.GroupRef{{ID: "g-adm", Name: "admins"}}, DestinationResource: &netbird.Resource{ID: "res-srv", Type: "host"}},
		{Enabled: true, Protocol: "tcp", Ports: []string{"22"}, Sources: []netbird.GroupRef{{ID: "g-adm", Name: "admins"}}, DestinationResource: &netbird.Resource{ID: "res-srv", Type: "host"}},
	}})
	m := Build(snap, ov, nil)
	for _, p := range m.Policies {
		if p.ID != "web" {
			continue
		}
		if got := p.Rules[0].DstEndpoints["res-srv"]; len(got) != 1 || got[0] != "web" {
			t.Errorf("port 443 should land on the web chip, got %v", p.Rules[0].DstEndpoints)
		}
		if p.Rules[1].DstEndpoints != nil {
			t.Errorf("port 22 has no endpoint, got %v", p.Rules[1].DstEndpoints)
		}
		return
	}
	t.Fatal("policy missing")
}

func TestLanAreaHoldsSubnet(t *testing.T) {
	snap := &netbird.Snapshot{}
	snap.Peers = []netbird.Peer{{ID: "p", Name: "box", NetworkAddresses: []struct {
		NetIP string `json:"net_ip"`
	}{{NetIP: "10.20.4.9/24"}}}}
	snap.Networks = []netbird.Network{{ID: "n", Name: "N", ResourceList: []netbird.NetworkResource{
		{ID: "wide", Name: "lan", Address: "10.20.0.0/16", Type: "subnet", Enabled: true},
		{ID: "srv", Name: "servers", Address: "10.20.4.0/24", Type: "subnet", Enabled: true}}}}
	ov, err := overlay.Parse([]byte(`
map:
  id: site
  label: Site
  style: site
  resources: [lan]
  children:
    - {id: router, label: Router, kind: router}
    - id: srv-area
      label: servers
      style: lan
      resources: [servers]
      children:
        - {id: x, label: X}
`))
	if err != nil {
		t.Fatal(err)
	}
	m := Build(snap, ov, nil)
	res := map[string]string{}
	for _, r := range m.Networks[0].Resources {
		res[r.ID] = r.Node
	}
	if res["wide"] != "site" || res["srv"] != "srv-area" {
		t.Fatalf("subnets should map to the site and the LAN area: %v", res)
	}
	for _, n := range m.Nodes {
		if n.Label == "box" && n.In != "srv-area" {
			t.Fatalf("peer in 10.20.4.0/24 should go into the LAN area, got %q", n.In)
		}
	}
}

func TestBuildWithoutOverlay(t *testing.T) {
	snap, _ := fixture(t)
	m := Build(snap, nil, nil)
	if len(m.Nodes) < 3 || m.Meta.W <= 0 {
		t.Fatalf("auto layout failed: %d nodes, w=%v", len(m.Nodes), m.Meta.W)
	}
}

func TestProxmoxAndChips(t *testing.T) {
	snap := &netbird.Snapshot{}
	snap.Peers = []netbird.Peer{{ID: "p-gw", Name: "gw", IP: "100.64.0.2", NetworkAddresses: []struct {
		NetIP string `json:"net_ip"`
	}{{NetIP: "10.0.0.20/24"}}}}
	snap.Networks = []netbird.Network{{ID: "n", Name: "N", ResourceList: []netbird.NetworkResource{
		{ID: "r-app", Name: "app host", Address: "10.0.0.30/32", Type: "host", Enabled: true}}}}
	var svc netbird.Service
	svc.ID, svc.Domain, svc.Enabled = "s", "wiki.example.com", true
	svc.Targets = []netbird.ServiceTarget{{Enabled: true, TargetID: "r-app", TargetType: "host", Host: "10.0.0.30", Port: 3000, Protocol: "http"}}
	snap.Services = []netbird.Service{svc}
	pve := []proxmox.Cluster{{Name: "c1", Nodes: []proxmox.Node{{Name: "n1", IP: "10.0.0.1", Online: true}, {Name: "n2", IP: "10.0.0.2", Online: true}},
		Guests: []proxmox.Guest{
			{VMID: 101, Name: "gateway-ct", Type: "lxc", Node: "n1", Status: "running", HA: "started", IPs: []string{"10.0.0.20"}},
			{VMID: 102, Name: "apps", Type: "lxc", Node: "n2", Status: "running", HA: "started", IPs: []string{"10.0.0.30"}},
			{VMID: 200, Name: "local-vm", Type: "qemu", Node: "n2", Status: "stopped"},
			{VMID: 300, Name: "junk", Type: "lxc", Node: "n1", Status: "stopped"},
		}}}
	ov, err := overlay.Parse([]byte(`
map: {id: site, label: Site, style: site, children: [{proxmox: c1}]}
extend:
  apps: {chips: true, note: "docker host"}
  junk: {hidden: true}
`))
	if err != nil {
		t.Fatal(err)
	}
	m := Build(snap, ov, pve)
	by := map[string]*Node{}
	for _, n := range m.Nodes {
		by[n.Label] = n
	}
	parentKind := func(id string) string {
		for _, c := range m.Containers {
			if c.ID == id {
				return c.Kind + ":" + c.Label
			}
		}
		return ""
	}
	gw := by["gw"]
	if gw == nil || gw.Kind != "peer" || !strings.Contains(gw.Sub, "ct101") {
		t.Fatalf("guest 101 should be the NetBird peer gw (matched by LAN address): %+v", gw)
	}
	if by["local-vm"] == nil || by["local-vm"].Status != "stopped" || by["local-vm"].In != "n2" {
		t.Errorf("non-HA guest should sit on its node, marked stopped: %+v", by["local-vm"])
	}
	if by["junk"] != nil {
		t.Error("hidden guest should not be drawn")
	}
	for _, r := range m.Networks[0].Resources {
		if r.Node != "apps" {
			t.Errorf("resource should map to the guest by address, got %q", r.Node)
		}
	}
	if tg := m.Services[0].Targets[0]; tg.Node != "apps-3000" || by["wiki :3000"] == nil {
		t.Errorf("service should land on an auto chip: %+v", tg)
	}
	found := false
	for _, c := range m.Containers {
		if c.Label == "HA guests" && c.Kind == "lan" {
			found = true
		}
	}
	if !found || !strings.Contains(by["apps"].Sub, "on n2") {
		t.Errorf("HA guests area missing or apps lacks its current node: %q %v", by["apps"].Sub, parentKind(by["apps"].In))
	}
}

func TestPrivateServiceAuth(t *testing.T) {
	snap, ov := fixture(t)
	snap.Services[0].Private = true
	snap.Services[0].AccessGroups = []string{"g-adm"}
	m := Build(snap, ov, nil)
	s := m.Services[0]
	if s.Auth != "private" || s.AuthText != "NetBird only" || len(s.Groups) != 1 || s.Groups[0] != "admins" {
		t.Fatalf("auth = %q / %q, groups %v", s.Auth, s.AuthText, s.Groups)
	}
}

// The next hops of a hint follow the load balancer, also when the proxy reaches it as a direct upstream; a target that
// is one of these hops itself (another path of the same service) gets none.
func TestThenBehindDirectUpstream(t *testing.T) {
	snap, _ := fixture(t)
	balancer := netbird.ServiceTarget{Enabled: true, TargetType: "host", Host: "10.9.0.1", Port: 8490, Protocol: "http"}
	balancer.Options.DirectUpstream = true
	plain := netbird.ServiceTarget{Enabled: true, TargetType: "host", Host: "10.0.0.5", Port: 8080, Protocol: "http"}
	balancer.Path = "/public"
	snap.Services[0].Targets = []netbird.ServiceTarget{plain, balancer}
	ov, err := overlay.Parse([]byte(`
map:
  dir: row
  children:
    - {id: lb, label: Balancer, kind: proxy, endpoints: ["10.9.0.1:8490"]}
    - {id: web-a, label: Web A, kind: service, endpoints: ["10.0.0.5:8080"]}
    - {id: web-b, label: Web B, kind: service}
services:
  hints:
    app.example.com: {then: [web-a, web-b], note: balanced}
`))
	if err != nil {
		t.Fatal(err)
	}
	svc := Build(snap, ov, nil).Services[0]
	if svc.Note != "balanced" || len(svc.Targets) != 2 {
		t.Fatalf("service: %+v", svc)
	}
	if tg := svc.Targets[0]; tg.Node != "web-a" || len(tg.Then) != 0 {
		t.Errorf("plain target: %+v", tg)
	}
	if tg := svc.Targets[1]; tg.Node != "lb" || !tg.Direct || strings.Join(tg.Then, ",") != "web-a,web-b" {
		t.Errorf("balancer target: %+v", tg)
	}
}
