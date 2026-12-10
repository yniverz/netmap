package model

import (
	"strings"
	"testing"

	"github.com/yniverz/netmap/internal/facts"
	"github.com/yniverz/netmap/internal/netbird"
	"github.com/yniverz/netmap/internal/overlay"
	"github.com/yniverz/netmap/internal/proxmox"
)

func TestDerive(t *testing.T) {
	yes, no := true, false
	ov := &overlay.Overlay{Lean: &overlay.Lean{
		Sites:  []overlay.LeanSite{{Name: "Alpha", Network: "Alpha0"}, {Name: "Beta", Network: "Beta0"}, {Name: "Gamma", Network: "Gamma0"}},
		Hosts:  []overlay.LeanHost{{ID: "beta-box", Label: "Beta box", Address: "10.20.0.1", Kind: "router"}, {ID: "gamma-r", Address: "10.30.1.1", Kind: "router"}},
		Extend: []overlay.LeanExtend{{Name: "ctrl", Parts: []string{"proxy"}, Proxy: "proxy"}},
		Checks: []overlay.Check{{Name: "Mail SMTP mx.example.com", Kind: "tcp", Target: "old.example.com", Port: 25}},
		Roles:  map[string]string{"Lab": "infra"},
	}}
	snap := &netbird.Snapshot{
		Networks: []netbird.Network{{Name: "Gamma0", ResourceList: []netbird.NetworkResource{{Type: "subnet", Address: "10.30.0.0/16", Enabled: true}}}},
		Peers:    []netbird.Peer{{Name: "edge", ConnectionIP: "198.51.100.5"}, {Name: "gw-a", ConnectionIP: "203.0.113.10"}},
		ProxyInstances: []netbird.ProxyInstance{
			{Cluster: "a.proxy.example.com", Addresses: []struct {
				IP string `json:"ip"`
			}{{IP: "172.17.0.1/16"}, {IP: "10.10.4.116/24"}}},
			{Cluster: "main.proxy.example.com", Addresses: []struct {
				IP string `json:"ip"`
			}{{IP: "172.30.0.4/24"}}},
		},
		Services: []netbird.Service{{Domain: "app.example.com", Enabled: true, Mode: "http"},
			{Domain: "files.example.com", Enabled: true}},
	}
	pve := []proxmox.Cluster{{Name: "c", Guests: []proxmox.Guest{
		{Name: "mail", Status: "running", MACs: []string{"bc:24:11:00:00:01"}, OnBoot: &yes},
		{Name: "gpu", Status: "running", MACs: []string{"bc:24:11:00:00:02"}, OnBoot: &no},
		{Name: "ha-guest", Status: "running", OnBoot: &no, HA: "started"},
		{Name: "Lab", Status: "stopped", OnBoot: &no},
		{Name: "unknown", Status: "running"},
		{Name: "px", Status: "running", IPs: []string{"10.10.4.116"}, OnBoot: &yes},
	}}}
	k := facts.Learned{
		Gateways:  map[string]string{"Alpha": "10.10.0.1", "Beta": "10.20.0.1", "Gamma": "10.30.4.1"}, // Gamma: the overlay's router has another address
		PublicIPs: map[string]string{"Alpha": "203.0.113.10"},
		MACs:      map[string]string{"bc:24:11:00:00:01": "10.10.4.23"},
		NetBird:   facts.NetBird{Management: "https://control.example.com:443", Signal: "https://signal.example.com:443", Relays: []string{"stun:relay.example.com:3478", "rels://relay.example.com:443"}},
	}
	d := DNSInfo{
		A: map[string][]string{"app.example.com": {"198.51.100.5"}, "files.example.com": {"198.51.100.5"}, "relay.example.com": {"198.51.100.5"},
			"mx.example.com": {"203.0.113.10"}},
		MX:   map[string][]string{"example.com": {"mx.example.com"}},
		Open: map[string]bool{"mx.example.com:993": true},
	}
	out, guests, notes := Derive(ov, snap, pve, k, d)
	l := out.Lean
	joined := strings.Join(notes, "\n")

	if len(l.Hosts) != 3 || l.Hosts[2].ID != "alpha-router" || l.Hosts[2].Address != "10.10.0.1" || l.Hosts[2].Kind != "router" {
		t.Errorf("router: %+v", l.Hosts)
	}
	if g := guests[0].Guests; len(g[0].IPs) != 1 || g[0].IPs[0] != "10.10.4.23" || len(g[1].IPs) != 0 {
		t.Errorf("guest addresses: %+v", g)
	}
	if l.Roles["gpu"] != "intermittent" || l.Roles["ha-guest"] != "" || l.Roles["mail"] != "" || l.Roles["unknown"] != "" || l.Roles["Lab"] != "infra" {
		t.Errorf("roles: %v", l.Roles)
	}
	if strings.Join(l.EntryPublic, ",") != "internet,edge,ctrl/proxy" {
		t.Errorf("entry: %v", l.EntryPublic)
	}
	want := map[string]string{
		"NetBird management":        "https://control.example.com/api/instance|all|",
		"NetBird signal":            "https://signal.example.com/|all|",
		"NetBird relay":             "https://relay.example.com/|all|edge",
		"Mail IMAPS mx.example.com": "mx.example.com|outside|Alpha",
	}
	got := map[string]string{}
	for i, c := range l.Checks {
		got[c.Name] = c.Target + "|" + l.CheckFrom[i] + "|" + l.CheckAt[i]
	}
	for n, w := range want {
		if got[n] != w {
			t.Errorf("check %s: got %q want %q", n, got[n], w)
		}
	}
	if len(l.Checks) != 5 { // the overlay's SMTP check stays, nothing doubles it
		t.Errorf("checks: %v\n%s", got, joined)
	}
	if len(l.Extend) != 2 || l.Extend[1].Name != "px" || l.Extend[1].Cluster != "a.proxy.example.com" {
		t.Errorf("proxy instance box: %+v", l.Extend)
	}
	if len(ov.Lean.Hosts) != 2 || len(ov.Lean.Extend) != 1 || len(ov.Lean.Checks) != 1 || ov.Lean.Roles["gpu"] != "" {
		t.Error("the overlay itself was changed")
	}
}
