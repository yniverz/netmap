package monitor

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/yniverz/netmap/internal/checks"
	"github.com/yniverz/netmap/internal/model"
)

// A small network: netmap runs on 10.20.4.30 (LAN 10.20.4.0/24) and is the NetBird peer "nm" (100.64.0.9,
// groups All + netmap). A second site 10.30.0.0/16 sits behind a routing peer; policies allow netmap ICMP
// there, plus TCP 8006 to one host.
// servicesModel is the model of servicesSetup.
func servicesModel() *model.Model {
	return &model.Model{
		Nodes: []*model.Node{
			{ID: "nm", Kind: "peer", Label: "netmap", IP: "100.64.0.9", Groups: []string{"All", "netmap"}, Connected: true},
			{ID: "apps", Kind: "device", Label: "apps", Address: "10.20.4.10"},
			{ID: "apps-3000", Kind: "service", Label: "wiki :3000", Endpoint: "10.20.4.10:3000"},
		},
		Networks: []model.Network{{ID: "n2", Name: "site2", Resources: []model.Resource{
			{ID: "r-lan", Name: "site2-lan", Address: "10.30.0.0/16", Enabled: true, Groups: []string{"res-site2"}},
			{ID: "r-pve", Name: "pve", Address: "10.30.1.5/32", Enabled: true, Groups: []string{"pve-nodes"}},
		}}},
		Policies: []model.Policy{
			{Name: "netmap-icmp", Enabled: true, Rules: []model.Rule{{Enabled: true, Action: "accept", Src: []string{"netmap"}, Dst: []string{"res-site2"}, Proto: "icmp"}}},
			{Name: "netmap-pve", Enabled: true, Rules: []model.Rule{{Enabled: true, Action: "accept", Src: []string{"netmap"}, Dst: []string{"pve-nodes"}, Proto: "tcp", Ports: "8006"}}},
		},
		Services: []model.Service{
			{ID: "s-wiki", Domain: "wiki.example.com", Enabled: true, Auth: "none", Cluster: "proxy.example.com", PassHost: true,
				Targets: []model.Target{{Host: "10.20.4.10", Port: 3000, Proto: "http", Enabled: true, Node: "apps-3000"}, {Host: "10.20.4.10", Port: 3000, Proto: "http", Path: "/api", Enabled: true}}},
			{ID: "s-pbx", Domain: "pbx.example.com", Enabled: true, Auth: "sso", Cluster: "proxy.example.com",
				Targets: []model.Target{{Host: "10.30.1.82", Port: 80, Proto: "http", Enabled: true}}},
			{ID: "s-pve", Domain: "pve.example.com", Enabled: true, Auth: "sso", Cluster: "proxy.example.com",
				Targets: []model.Target{{Host: "10.30.1.5", Port: 8006, Proto: "https", Enabled: true}}},
		},
	}
}

func servicesSetup(t *testing.T) *Monitor {
	t.Helper()
	old := interfaceAddrs
	interfaceAddrs = func() []netip.Prefix {
		return []netip.Prefix{netip.MustParsePrefix("10.20.4.30/24"), netip.MustParsePrefix("100.64.0.9/16"), netip.MustParsePrefix("127.0.0.1/8")}
	}
	t.Cleanup(func() { interfaceAddrs = old })
	m := New(Config{DataDir: t.TempDir(), LocalNets: []netip.Prefix{netip.MustParsePrefix("10.20.0.0/16"), netip.MustParsePrefix("10.30.0.0/16"), netip.MustParsePrefix("100.64.0.0/16")}})
	md := servicesModel()
	m.Derive(md, nil)
	return m
}

func TestServiceLayers(t *testing.T) {
	m := servicesSetup(t)
	f := m.checks["svc:pbx.example.com"] // first SSO service by name: the proxy answers it itself
	if f == nil || f.Layer != LayerFront || f.Interval != 60 {
		t.Fatalf("front door: %+v", f)
	}
	w := m.checks["svc:wiki.example.com"]
	if w == nil || w.Layer != LayerService || w.Interval != ServiceInterval || w.front != f.ID {
		t.Fatalf("end to end: %+v", w)
	}
	b := m.checks["be:wiki.example.com@10.20.4.10:3000"] // local LAN, two targets on one backend = one check
	if b == nil || b.Kind != checks.Backend || b.Runner != Server || b.Host != "wiki.example.com" || b.Target != "http://10.20.4.10:3000/" {
		t.Fatalf("local backend: %+v", b)
	}
	if p := m.checks["be:pve.example.com@10.30.1.5:8006"]; p == nil || p.Target != "https://10.30.1.5:8006/" || p.Host != "" {
		t.Fatalf("backend allowed by policy: %+v", p)
	}
	if _, ok := m.checks["be:pbx.example.com@10.30.1.82:80"]; ok {
		t.Fatal("pbx: only ICMP is allowed there – must not be checked directly")
	}
	if len(m.unchecked) != 1 || m.unchecked[0].Domain != "pbx.example.com" || !strings.Contains(m.unchecked[0].Reason, "TCP 80") {
		t.Fatalf("unchecked: %+v", m.unchecked)
	}
	if _, ok := m.checks["tcp:apps-3000"]; ok {
		t.Fatal("the chip's port check is covered by the backend check")
	}
	if g := b.Group; len(g) == 0 || g[0] == "Web services" && len(b.Node) > 0 && false {
		t.Fatalf("group %v", g)
	}
}

func TestServiceAlertWaitsForLowerLayers(t *testing.T) {
	m := servicesSetup(t)
	now := time.Now().Add(-10 * time.Minute)
	fail := func(id string, n int) {
		for i := 0; i < n; i++ {
			m.record(checks.Result{Check: id, Runner: Server, Time: now, Sent: 1, Received: 0, Loss: 1, Error: "HTTP 502"})
			now = now.Add(time.Minute)
		}
	}
	m.record(checks.Result{Check: "be:wiki.example.com@10.20.4.10:3000", Runner: Server, Time: now, Sent: 1, Received: 1, Med: 2}) // it worked before
	now = now.Add(time.Minute)
	fail("be:wiki.example.com@10.20.4.10:3000", 3)
	fail("svc:wiki.example.com", 3)
	var be, svc *Event
	for _, e := range m.Events("", 100, 0) {
		e := e
		if e.Kind == EvDown && e.Check == "be:wiki.example.com@10.20.4.10:3000" {
			be = &e
		}
		if e.Kind == EvDown && e.Check == "svc:wiki.example.com" {
			svc = &e
		}
	}
	if be == nil || !be.Notified {
		t.Fatalf("the backend going down is the news: %+v", be)
	}
	if svc == nil || svc.Notified {
		t.Fatalf("the end-to-end check going down with it must not be sent again: %+v", svc)
	}
}

func TestPortIn(t *testing.T) {
	for _, c := range []struct {
		ports string
		port  int
		want  bool
	}{{"", 80, true}, {"80, 443", 443, true}, {"80, 443", 8080, false}, {"47998-48000", 47999, true}, {"1514, 1515", 1516, false}} {
		if portIn(c.ports, c.port) != c.want {
			t.Errorf("portIn(%q, %d) != %v", c.ports, c.port, c.want)
		}
	}
}

func TestBackendNeverAnsweredIsNoOutage(t *testing.T) {
	m := servicesSetup(t)
	id := "be:pve.example.com@10.30.1.5:8006"
	now := time.Now().Add(-10 * time.Minute)
	for i := 0; i < 5; i++ {
		m.record(checks.Result{Check: id, Runner: Server, Time: now, Sent: 1, Error: "i/o timeout", Loss: 1})
		now = now.Add(time.Minute)
	}
	if k := kinds(m); strings.Contains(k, "down") {
		t.Fatalf("a backend that never answered must not go down: %s", k)
	}
	var st CheckStatus
	for _, c := range m.Status().Checks {
		if c.ID == id {
			st = c
		}
	}
	if st.State != Unknown || !strings.Contains(st.Reason, "never answered") {
		t.Fatalf("state %s / %q", st.State, st.Reason)
	}
	// once it has answered, a failure counts
	m.record(checks.Result{Check: id, Runner: Server, Time: now, Sent: 1, Received: 1, Med: 3})
	for i := 0; i < 3; i++ {
		now = now.Add(time.Minute)
		m.record(checks.Result{Check: id, Runner: Server, Time: now, Sent: 1, Error: "i/o timeout", Loss: 1})
	}
	if k := kinds(m); !strings.Contains(k, "down") {
		t.Fatalf("after answering once, a failure is an outage: %q", k)
	}
}

func TestPublicAddressChecks(t *testing.T) {
	m := New(Config{DataDir: t.TempDir()})
	md := &model.Model{Nodes: []*model.Node{
		{ID: "gw1", Kind: "peer", Label: "gw1", IP: "100.64.0.2", OS: "Debian", PublicIP: "203.0.113.5", Connected: true},
		{ID: "gw2", Kind: "peer", Label: "gw2", IP: "100.64.0.3", OS: "Debian", PublicIP: "203.0.113.5", Connected: true},
		{ID: "vps", Kind: "peer", Label: "vps", IP: "100.64.0.4", OS: "Ubuntu", PublicIP: "198.51.100.9", Connected: true},
		{ID: "mac", Kind: "peer", Label: "mac", IP: "100.64.0.5", OS: "Darwin 27", PublicIP: "192.0.2.77", Connected: true},
	}}
	m.Derive(md, nil)
	var pubs []*Check
	for _, c := range m.checks {
		if c.Layer == LayerPublic {
			pubs = append(pubs, c)
		}
	}
	if len(pubs) != 2 {
		t.Fatalf("one check per server/gateway public address, laptops left out: %d", len(pubs))
	}
	g := m.checks["pub:gw1"]
	if g == nil || g.Target != "203.0.113.5" || m.checks["trace:pub:gw1"] == nil {
		t.Fatalf("shared address named after the first peer, with a traceroute: %+v", g)
	}
	now := time.Now().Add(-10 * time.Minute)
	for i := 0; i < 4; i++ {
		m.record(checks.Result{Check: "pub:vps", Runner: Server, Time: now, Sent: 5, Loss: 1, Error: "no reply"})
		now = now.Add(time.Minute)
	}
	if k := kinds(m); strings.Contains(k, "down") {
		t.Fatalf("an address that never answered (ICMP blocked) is no outage: %s", k)
	}
}

func TestEndToEndChecksAreNoAnomalySignal(t *testing.T) {
	m := servicesSetup(t)
	if anomalyEligible(m.checks["svc:wiki.example.com"]) {
		t.Error("the 10-minute end-to-end check must not feed the anomaly/group detection")
	}
	if !anomalyEligible(m.checks["svc:pbx.example.com"]) {
		t.Error("the front door is watched")
	}
}

// public_name: a DNS check against the address NetBird sees, generous before "down"; a name nothing connects
// from (gateways on the LAN) becomes the site's address check itself
func TestPublicNameChecks(t *testing.T) {
	m := New(Config{DataDir: t.TempDir()})
	md := &model.Model{
		Containers: []model.Container{
			{ID: "ka", Kind: "site", Label: "Karlsruhe", PublicName: "ka.example.com"},
			{ID: "stg", Kind: "site", Label: "Stuttgart", PublicName: "stg.example.com"},
		},
		Nodes: []*model.Node{
			{ID: "gw-ka", Kind: "peer", Label: "gw-ka", In: "ka", IP: "100.64.0.2", OS: "Debian", PublicIP: "203.0.113.5", Connected: true},
			{ID: "gw-stg", Kind: "peer", Label: "gw-stg", In: "stg", IP: "100.64.0.3", OS: "Debian", Connected: true},
			{ID: "vps", Kind: "peer", Label: "vps", IP: "100.64.0.4", OS: "Debian", PublicIP: "198.51.100.9", PublicName: "vps.example.com", Connected: true},
		}}
	m.Derive(md, nil)
	d := m.checks["dns:ka.example.com"]
	if d == nil || d.Kind != checks.DNS || d.Target != "ka.example.com" || !slices.Equal(d.Expect, []string{"203.0.113.5"}) || d.Interval != 120 || d.Name != "Karlsruhe DNS name (ka.example.com)" {
		t.Fatalf("DNS check against the site's NetBird address: %+v", d)
	}
	if p := m.checks["pub:karlsruhe"]; p == nil || p.PublicName != "ka.example.com" {
		t.Fatalf("the address check knows its name: %+v", p)
	}
	if v := m.checks["dns:vps.example.com"]; v == nil || !slices.Equal(v.Expect, []string{"198.51.100.9"}) {
		t.Fatalf("a server's own public_name: %+v", v)
	}
	if s := m.checks["pub:stuttgart"]; s == nil || s.Target != "stg.example.com" || s.Kind != checks.Ping || m.checks["dns:stg.example.com"] != nil {
		t.Fatalf("no NetBird address for Stuttgart: its address check pings the name, nothing to compare: %+v", s)
	}
	// pointing elsewhere: degraded at once, down only after 30 minutes
	now := time.Now().Add(-time.Hour)
	for i := 0; i < 14; i++ {
		m.record(checks.Result{Check: "dns:ka.example.com", Runner: Server, Time: now, Sent: 1, Loss: 1, Error: "points elsewhere"})
		now = now.Add(2 * time.Minute)
	}
	if k := kinds(m); strings.Contains(k, "down") {
		t.Fatalf("28 minutes pointing elsewhere: no alert yet, got %s", k)
	}
	m.record(checks.Result{Check: "dns:ka.example.com", Runner: Server, Time: now, Sent: 1, Loss: 1, Error: "points elsewhere"})
	if k := kinds(m); k != "down" {
		t.Fatalf("30 minutes: down, got %q", k)
	}
}

// a site's public address is its router's outside: with exactly one router box in the site, the address and DNS
// checks sit on it; without one (or with two) they stay on the first peer / the site
func TestPublicChecksSitOnTheSiteRouter(t *testing.T) {
	m := New(Config{DataDir: t.TempDir()})
	md := &model.Model{
		Containers: []model.Container{
			{ID: "ka", Kind: "site", Label: "Karlsruhe", PublicName: "ka.example.com"},
			{ID: "ka-row", Kind: "plain", In: "ka"},
			{ID: "stg", Kind: "site", Label: "Stuttgart", PublicName: "stg.example.com"},
			{ID: "wtd", Kind: "site", Label: "Weiterdingen"},
		},
		Nodes: []*model.Node{
			{ID: "ka-router", Kind: "router", Label: "router", In: "ka-row", Address: "10.1.1.1"},
			{ID: "gw-ka", Kind: "peer", Label: "gw-ka", In: "ka", IP: "100.64.0.2", OS: "Debian", PublicIP: "203.0.113.5", Connected: true},
			{ID: "udm", Kind: "router", Label: "UDM", In: "stg", Address: "10.0.1.1"},
			{ID: "gw-stg", Kind: "peer", Label: "gw-stg", In: "stg", IP: "100.64.0.3", OS: "Debian", Connected: true},
			{ID: "r1", Kind: "router", Label: "r1", In: "wtd"},
			{ID: "r2", Kind: "router", Label: "r2", In: "wtd"},
			{ID: "gw-wtd", Kind: "peer", Label: "gw-wtd", In: "wtd", IP: "100.64.0.4", OS: "Debian", PublicIP: "203.0.113.9", Connected: true},
			{ID: "vps", Kind: "peer", Label: "vps", IP: "100.64.0.5", OS: "Debian", PublicIP: "198.51.100.9", Connected: true},
		}}
	m.Derive(md, nil)
	for id, want := range map[string]string{
		"pub:karlsruhe":      "ka-router", // through an unlabelled row box
		"dns:ka.example.com": "ka-router",
		"pub:stuttgart":      "udm",    // the name-only check of a site without a NetBird address
		"pub:weiterdingen":   "gw-wtd", // two routers: unclear which, stays on the peer
		"pub:vps":            "vps",
	} {
		if c := m.checks[id]; c == nil || c.Node != want {
			t.Errorf("%s: want on %s, got %+v", id, want, c)
		}
	}
}

// L4 services: a port check per proxy instance of the cluster, run by the probe in the instance's network that
// the allowed source ranges admit; the target as a TCP backend check; UDP and clusters without an instance
// are listed as not checked.
func TestL4Services(t *testing.T) {
	old := interfaceAddrs
	interfaceAddrs = func() []netip.Prefix {
		return []netip.Prefix{netip.MustParsePrefix("10.20.4.30/24"), netip.MustParsePrefix("100.64.0.9/16")}
	}
	t.Cleanup(func() { interfaceAddrs = old })
	m := New(Config{DataDir: t.TempDir(), Probes: map[string]string{"site2": "a", "faraway": "b"}})
	m.probeNets = map[string][]netip.Prefix{"site2": {netip.MustParsePrefix("10.30.0.0/16")}, "faraway": {netip.MustParsePrefix("10.40.0.0/16")}}
	md := servicesModel()
	md.ProxyInstances = []model.ProxyInstance{
		{Cluster: "site2.proxy.example.com", Box: "px-a", Label: "px-a", Address: "10.30.1.116"},
		{Cluster: "site2.proxy.example.com", Box: "px-b", Label: "px-b", Address: "10.30.1.117"},
		{Cluster: "lan.proxy.example.com", Box: "px-l", Label: "px-l", Address: "10.20.4.40"},
	}
	l4 := func(id, domain, mode, cluster string, port int, cidrs ...string) model.Service {
		return model.Service{ID: id, Domain: domain, Enabled: true, Mode: mode, Cluster: cluster, ListenPort: port, AllowedCIDRs: cidrs,
			Targets: []model.Target{{Host: "10.20.4.21", Port: port, Proto: mode, Enabled: true, Node: "siem"}}}
	}
	md.Services = append(md.Services,
		l4("s-agent", "agent.site2.proxy.example.com", "tcp", "site2.proxy.example.com", 1514, "10.30.0.0/16"),
		l4("s-tls", "secure.site2.proxy.example.com", "tls", "site2.proxy.example.com", 8443),
		l4("s-dns", "dns.site2.proxy.example.com", "udp", "site2.proxy.example.com", 53),
		l4("s-elsewhere", "x.site2.proxy.example.com", "tcp", "site2.proxy.example.com", 1600, "192.0.2.0/24"),
		l4("s-orphan", "y.nowhere.example.com", "tcp", "nowhere.example.com", 1700),
		l4("s-lan", "z.lan.proxy.example.com", "tcp", "lan.proxy.example.com", 1800, "10.20.4.0/24"),
		l4("s-routed", "pve2.site2.proxy.example.com", "tcp", "site2.proxy.example.com", 8006, "10.30.0.0/16"),
	)
	// the policy netmap-pve allows TCP 8006 to pve-nodes: make the instance one
	md.Networks[0].Resources = append(md.Networks[0].Resources, model.Resource{ID: "r-px", Name: "px-a", Address: "10.30.1.116/32", Enabled: true, Groups: []string{"pve-nodes"}})
	m.Derive(md, nil)
	for _, box := range []string{"px-a", "px-b"} {
		c := m.checks["l4:agent.site2.proxy.example.com@"+box]
		if c == nil || c.Layer != LayerPort || c.Kind != checks.TCP || c.Port != 1514 || c.Hold != l4Hold || c.Count != 1 ||
			c.Runner != Probe || !slices.Equal(c.onlyProbes, []string{"site2"}) || c.Node != box {
			t.Fatalf("port check on %s: %+v", box, c)
		}
	}
	if c := m.checks["l4:secure.site2.proxy.example.com@px-a"]; c == nil || c.Hold != 0 || !slices.Equal(c.onlyProbes, []string{"site2"}) {
		t.Fatalf("tls port (no hold, no ranges = any probe in that network): %+v", c)
	}
	if c := m.checks["l4:pve2.site2.proxy.example.com@px-a"]; c == nil || c.Runner != Server {
		t.Fatalf("a NetBird policy lets netmap reach the port and the range holds the instance (masquerading gateway): %+v", c)
	}
	if c := m.checks["l4:z.lan.proxy.example.com@px-l"]; c == nil || c.Runner != Server {
		t.Fatalf("an instance on netmap's own LAN, range admits it: %+v", c)
	}
	b := m.checks["be:agent.site2.proxy.example.com@10.20.4.21:1514"]
	if b == nil || b.Kind != checks.TCP || b.Target != "10.20.4.21" || b.Port != 1514 || b.Runner != Server || b.Layer != LayerBackend {
		t.Fatalf("backend: %+v", b)
	}
	for _, id := range []string{"l4:dns.site2.proxy.example.com@px-a", "l4:x.site2.proxy.example.com@px-a", "l4:y.nowhere.example.com@px-a"} {
		if m.checks[id] != nil {
			t.Errorf("%s must not be checked", id)
		}
	}
	why := map[string]string{}
	for _, u := range m.unchecked {
		why[u.Domain] += u.Reason + ";"
	}
	for d, want := range map[string]string{"dns.site2.proxy.example.com": "UDP", "x.site2.proxy.example.com": "allowed source ranges", "y.nowhere.example.com": "proxy_cluster: nowhere.example.com"} {
		if !strings.Contains(why[d], want) {
			t.Errorf("unchecked %s: %q, want %q", d, why[d], want)
		}
	}
	// the port's alerts wait while the backend is down (whoever measures it)
	m.alerts[key{b.ID, Server}] = &alertState{Down: true}
	if !m.lowerLayerFailing("l4:agent.site2.proxy.example.com@px-a", "site2") {
		t.Error("backend down should hold the port check's alert")
	}
}
