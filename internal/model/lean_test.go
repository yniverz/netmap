package model

import (
	"encoding/json"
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
