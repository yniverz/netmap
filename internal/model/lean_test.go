package model

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/yniverz/netmap/internal/netbird"
	"github.com/yniverz/netmap/internal/overlay"
	"github.com/yniverz/netmap/internal/proxmox"
)

// The lean format places things from live data alone: site from the NetBird network, LAN area from its
// narrower subnet, hosts and the Proxmox cluster by address, laptops as roaming clients, a peer outside the
// networks in its named box, references between parts.
func TestLeanExpansion(t *testing.T) {
	var snap netbird.Snapshot
	if err := json.Unmarshal([]byte(`{"peers":[
	  {"id":"p1","name":"gw","ip":"100.64.0.2","os":"linux","connection_ip":"192.0.2.44","network_addresses":[{"net_ip":"10.20.4.2/24"}]},
	  {"id":"p2","name":"laptop","ip":"100.64.0.3","os":"Darwin 15","connection_ip":"198.51.100.99","network_addresses":[{"net_ip":"10.20.9.7/16"}]},
	  {"id":"p5","name":"phone","ip":"100.64.0.6","os":"iOS 27","connection_ip":"192.0.2.44","network_addresses":[{"net_ip":"10.20.9.8/16"}]},
	  {"id":"p3","name":"vps","ip":"100.64.0.4","os":"linux","network_addresses":[{"net_ip":"203.0.113.9/24"}]},
	  {"id":"p4","name":"stray","ip":"100.64.0.5","os":"linux","network_addresses":[{"net_ip":"192.0.2.5/24"}]}],
	  "networks":[{"id":"n1","name":"Home0"}],
	  "services":[{"id":"s1","domain":"a.example.com","enabled":true,"targets":[
	    {"host":"10.20.4.10","port":3000,"protocol":"http","enabled":true},{"host":"10.20.4.10","port":3001,"protocol":"http","enabled":true}]}]}`), &snap); err != nil {
		t.Fatal(err)
	}
	snap.Networks[0].ResourceList = []netbird.NetworkResource{
		{ID: "r1", Name: "home-lan", Address: "10.20.0.0/16", Type: "subnet", Enabled: true},
		{ID: "r2", Name: "home-lan-servers", Address: "10.20.4.0/24", Type: "subnet", Enabled: true},
		{ID: "r3", Name: "Printer", Address: "10.20.4.30/32", Type: "host", Enabled: true}, // nothing stands for it → own box
		{ID: "r4", Name: "Apps", Address: "10.20.4.10/32", Type: "host", Enabled: true},    // the guest "apps" has this IP
	}
	snap.Networks[0].RouterList = []netbird.NetworkRouter{{Peer: "p1", Enabled: true}}
	pve := []proxmox.Cluster{{Name: "c1", Nodes: []proxmox.Node{{Name: "node1", IP: "10.20.4.5", Online: true}},
		Guests: []proxmox.Guest{{VMID: 101, Name: "apps", Type: "lxc", Node: "node1", Status: "running", IPs: []string{"10.20.4.10"}}}}}
	o, err := overlay.Parse([]byte(`
sites:
  Home: { netbird_network: Home0 }
hosts_outside_netbird:
  router: { label: Router, address: 10.20.0.1, kind: router }
  nas:    { label: NAS, address: 10.20.4.20 }
  shop:   { label: Shop, address: 198.51.100.7, in_box: Cloud }
add_to_known_boxes:
  vps:
    in_box: Cloud
    services_inside: [traefik]
  apps:
    services_inside: ["web :8080"]
traffic_outside_netbird:
  Shop sync:
    - vps/traefik → shop (public)
    - apps :3000 → nas (lan)
extra_checks:
  - ping 198.51.100.7 as "Shop" at shop
`))
	if err != nil {
		t.Fatal(err)
	}
	m := Build(&snap, o, pve)
	in := func(label string) string {
		for _, n := range m.Nodes {
			if n.Label == label {
				var chain []string
				for i := n.In; i != ""; {
					found := false
					for _, c := range m.Containers {
						if c.ID == i {
							if c.Label != "" {
								chain = append([]string{c.Label}, chain...)
							}
							i, found = c.In, true
							break
						}
					}
					if !found {
						for _, x := range m.Nodes {
							if x.ID == i {
								if x.Label != "" {
									chain = append([]string{x.Label}, chain...)
								}
								i, found = x.In, true
								break
							}
						}
					}
					if !found {
						break
					}
				}
				return strings.Join(chain, " > ")
			}
		}
		return "?"
	}
	for label, want := range map[string]string{
		"NAS": "Home > servers", "Router": "Home", "Shop": "Cloud", "vps": "Cloud",
		// both have a Home LAN address; only the phone connects from where Home's routing peer does
		"laptop": "Roaming clients", "phone": "Home",
		"Printer": "Home > servers",
	} {
		if got := in(label); got != want {
			t.Errorf("%s in %q, want %q", label, got, want)
		}
	}
	if got := in("apps"); !strings.HasPrefix(got, "Home > servers") {
		t.Errorf("guest apps in %q (cluster should be in the servers LAN)", got)
	}
	for _, n := range m.Nodes {
		if n.Label == "Apps" {
			t.Error("a host resource a guest already stands for must not get a second box")
		}
	}
	if got := in("stray"); got == "Roaming clients" {
		t.Errorf("a server peer with an unknown address isn't a roaming client: %q", got)
	}
	for _, f := range m.Findings {
		if f.Level == "warn" {
			t.Errorf("finding: %s", f.Text)
		}
	}
	ep := false
	for _, n := range m.Nodes {
		if n.Label == "web :8080" && n.Endpoint == "10.20.4.10:8080" {
			ep = true
		}
	}
	if !ep {
		t.Error("a part named \"web :8080\" in a guest with a known address gets that endpoint")
	}
	if x := Expand(o, &snap, pve); len(x.Checks) != 1 || x.Checks[0].Box != "shop" {
		t.Errorf("checks must reach the monitor: %+v", x.Checks)
	}
	if len(m.Flows) != 1 {
		t.Fatalf("flows: %+v", m.Flows)
	}
}

// proxy_cluster marks where a proxy cluster's instances run: their addresses are where its L4 services listen.
func TestProxyInstances(t *testing.T) {
	var snap netbird.Snapshot
	if err := json.Unmarshal([]byte(`{"networks":[{"id":"n1","name":"Home0"}],
	  "services":[
	    {"id":"s1","domain":"agent.home.proxy.example.com","enabled":true,"mode":"tcp","listen_port":1514,"proxy_cluster":"home.proxy.example.com",
	     "access_restrictions":{"allowed_cidrs":["10.20.0.0/16"]},"targets":[{"host":"10.20.4.21","port":1514,"protocol":"tcp","enabled":true}]},
	    {"id":"s2","domain":"b.other.example.com","enabled":true,"mode":"tcp","listen_port":22,"proxy_cluster":"other.example.com","targets":[]}]}`), &snap); err != nil {
		t.Fatal(err)
	}
	snap.Networks[0].ResourceList = []netbird.NetworkResource{{ID: "r1", Name: "home-lan", Address: "10.20.0.0/16", Type: "subnet", Enabled: true}}
	pve := []proxmox.Cluster{{Name: "c1", Nodes: []proxmox.Node{{Name: "node1", IP: "10.20.4.5", Online: true}},
		Guests: []proxmox.Guest{{VMID: 106, Name: "proxy-1", Type: "lxc", Node: "node1", Status: "running", IPs: []string{"10.20.4.116"}}}}}
	o, err := overlay.Parse([]byte(`
sites:
  Home: { netbird_network: Home0 }
hosts_outside_netbird:
  proxy-2: { address: 10.20.4.117, proxy_cluster: home.proxy.example.com }
  spare:   { address: 10.20.4.118, proxy_cluster: unused.example.com }
add_to_known_boxes:
  proxy-1: { proxy_cluster: home.proxy.example.com }
`))
	if err != nil {
		t.Fatal(err)
	}
	m := Build(&snap, o, pve)
	got := map[string]string{}
	for _, p := range m.ProxyInstances {
		got[p.Label] = p.Cluster + " " + p.Address
	}
	if got["proxy-1"] != "home.proxy.example.com 10.20.4.116" || got["proxy-2"] != "home.proxy.example.com 10.20.4.117" {
		t.Fatalf("instances: %v", got)
	}
	var s1 Service
	for _, s := range m.Services {
		if s.ID == "s1" {
			s1 = s
		}
	}
	if s1.ListenPort != 1514 || len(s1.AllowedCIDRs) != 1 || s1.Mode != "tcp" {
		t.Fatalf("service: %+v", s1)
	}
	var texts []string
	for _, f := range m.Findings {
		texts = append(texts, f.Text)
	}
	all := strings.Join(texts, "\n")
	if !strings.Contains(all, "no NetBird service uses proxy cluster unused.example.com") || !strings.Contains(all, "Proxy cluster other.example.com has L4 services, but no box") {
		t.Fatalf("findings:\n%s", all)
	}
}

// L4 services become flows: the networks of their allowed ranges (or the used_by boxes) → each proxy instance
// (lan) → the target (mesh); one flow per cluster and target host, ports in the name.
func TestL4Flows(t *testing.T) {
	var snap netbird.Snapshot
	if err := json.Unmarshal([]byte(`{"networks":[{"id":"n1","name":"Home0"},{"id":"n2","name":"Lake0"}],
	  "services":[
	    {"id":"s1","domain":"agent.home.proxy.example.com","enabled":true,"mode":"tcp","listen_port":1514,"proxy_cluster":"home.proxy.example.com",
	     "access_restrictions":{"allowed_cidrs":["10.20.0.0/16"]},"targets":[{"host":"10.30.4.21","port":1514,"protocol":"tcp","enabled":true}]},
	    {"id":"s2","domain":"enroll.home.proxy.example.com","enabled":true,"mode":"tcp","listen_port":1515,"proxy_cluster":"home.proxy.example.com",
	     "access_restrictions":{"allowed_cidrs":["10.20.4.0/26"]},"targets":[{"host":"10.30.4.21","port":1515,"protocol":"tcp","enabled":true}]},
	    {"id":"s3","domain":"agent.lake.proxy.example.com","enabled":true,"mode":"tcp","listen_port":1514,"proxy_cluster":"lake.proxy.example.com",
	     "access_restrictions":{"allowed_cidrs":["10.40.0.0/16"]},"targets":[{"host":"10.30.4.21","port":1514,"protocol":"tcp","enabled":true}]}]}`), &snap); err != nil {
		t.Fatal(err)
	}
	snap.Networks[0].ResourceList = []netbird.NetworkResource{{ID: "r1", Name: "home-lan", Address: "10.20.0.0/16", Type: "subnet", Enabled: true}}
	snap.Networks[1].ResourceList = []netbird.NetworkResource{{ID: "r2", Name: "lake-lan", Address: "10.40.0.0/16", Type: "subnet", Enabled: true}}
	o, err := overlay.Parse([]byte(`
sites:
  Home: { netbird_network: Home0 }
  Lake: { netbird_network: Lake0 }
hosts_outside_netbird:
  siem:   { label: SIEM, address: 10.30.4.21 }
  px-1:   { address: 10.20.4.116, proxy_cluster: home.proxy.example.com }
  px-2:   { address: 10.20.4.117, proxy_cluster: home.proxy.example.com }
  px-l:   { address: 10.40.0.5, proxy_cluster: lake.proxy.example.com }
  boat:   { address: 10.40.0.9 }
service_hints:
  agent.lake.proxy.example.com: { used_by: [boat] }
`))
	if err != nil {
		t.Fatal(err)
	}
	m := Build(&snap, o, nil)
	flows := map[string]Flow{}
	for _, f := range m.Flows {
		flows[f.Name] = f
	}
	home, ok := flows["home.proxy.example.com :1514, :1515 → SIEM"]
	if !ok {
		t.Fatalf("flows: %+v", m.Flows)
	}
	has := func(f Flow, s [3]string) bool { return slices.Contains(f.Segs, s) }
	for _, px := range []string{"px-1", "px-2"} {
		if !has(home, [3]string{"home", px, "lan"}) {
			t.Errorf("site → %s missing (both ranges are in the home network): %v", px, home.Segs)
		}
	}
	mesh := 0
	for _, s := range home.Segs {
		if s[2] == "mesh" && (s[0] == "px-1" || s[0] == "px-2") {
			mesh++
		}
	}
	if mesh != 4 { // 2 instances × 2 port chips of the SIEM
		t.Errorf("instance → target segments: %v", home.Segs)
	}
	lake := flows["lake.proxy.example.com :1514 → SIEM"]
	if !has(lake, [3]string{"boat", "px-l", "lan"}) || has(lake, [3]string{"lake", "px-l", "lan"}) {
		t.Errorf("used_by replaces the network: %v", lake.Segs)
	}
}
