package overlay

import (
	"os"
	"testing"
)

const leanSample = `
sites:
  Home: { netbird_network: Home0 }
hosts_outside_netbird:
  router: { label: Router, address: 10.20.0.1, kind: router }
  shop:   { label: Shop, address: 203.0.113.5, in_box: Cloud }
add_to_known_boxes:
  vps:
    in_box: Cloud
    services_inside: [traefik, frps]
peers_without_ping: [sidecar]
public_entry:
  path: [internet, vps/traefik, gw/traefik]
traffic_outside_netbird:
  Relay:
    - "[a, b] → c (lan)"
    - c -> internet
extra_checks:
  - ping 1.1.1.1 as "Cloudflare" at internet
  - tcp mail.example.com:993 as "IMAPS"
`

func TestParseLean(t *testing.T) {
	o, err := Parse([]byte(leanSample))
	if err != nil {
		t.Fatal(err)
	}
	l := o.Lean
	if l == nil || len(l.Sites) != 1 || l.Sites[0].Network != "Home0" || len(l.Hosts) != 2 || l.Hosts[1].ID != "shop" {
		t.Fatalf("lean: %+v", l)
	}
	if f := l.Flows[0]; len(f.Hops) != 3 || f.Hops[1][0] != "b" || f.Hops[1][2] != "lan" || f.Hops[2][2] != "mesh" {
		t.Fatalf("flow: %+v", f)
	}
	if c := l.Checks[1]; c.Kind != "tcp" || c.Target != "mail.example.com" || c.Port != 993 || l.CheckAt[0] != "internet" {
		t.Fatalf("checks: %+v %v", l.Checks, l.CheckAt)
	}
	if _, err := Parse([]byte("sites:\n  X: { netbird_network: N, colour: red }\n")); err == nil {
		t.Fatal("unknown keys must be errors")
	}
}

func TestParseLeanDraft(t *testing.T) {
	b, err := os.ReadFile(os.Getenv("NETMAP_LEAN_DRAFT"))
	if err != nil {
		t.Skip("set NETMAP_LEAN_DRAFT to check a real file")
	}
	if _, err := Parse(b); err != nil {
		t.Fatal(err)
	}
}

func TestLeanBackendCheckHint(t *testing.T) {
	o, err := Parse([]byte("sites:\n  A: { netbird_network: N }\nservice_hints:\n  phone.example.com: { backend_check: false }\n"))
	if err != nil {
		t.Fatal(err)
	}
	h := o.Lean.ServiceHints["phone.example.com"]
	if h.BackendCheck == nil || *h.BackendCheck {
		t.Fatalf("backend_check not read: %+v", h)
	}
}

func TestLeanLocation(t *testing.T) {
	ov, err := Parse([]byte("sites:\n  Alpha: { netbird_network: A0, location: \"52.5200, 13.4050\" }\n" +
		"add_to_known_boxes:\n  vps: { in_box: Cloud, location: [48.1351, 11.5820] }\n"))
	if err != nil {
		t.Fatal(err)
	}
	if l := ov.Lean.Sites[0].Location; len(l) != 2 || l[0] != 52.52 || l[1] != 13.405 {
		t.Fatalf("site location: %v", l)
	}
	if l := ov.Lean.Extend[0].Location; len(l) != 2 || l[0] != 48.1351 {
		t.Fatalf("box location: %v", l)
	}
	for _, bad := range []string{"\"48.9\"", "\"91, 9\"", "\"a, b\""} {
		if _, err := Parse([]byte("sites:\n  Alpha: { netbird_network: A0, location: " + bad + " }\n")); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}

func TestLeanHopLocations(t *testing.T) {
	ov, err := Parse([]byte("sites:\n  Alpha: { netbird_network: A0 }\nhop_locations:\n  \"*.transit.example\": fra\n  198.51.100.0/24: \"Nowhere 10.5, 20.25\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	h := ov.Lean.HopLocations
	if len(h) != 2 || h[0].City.Name != "Frankfurt" || !h[1].Matches("198.51.100.7", "") {
		t.Fatalf("hop_locations: %+v", h)
	}
	if _, err := Parse([]byte("sites:\n  Alpha: { netbird_network: A0 }\nhop_locations:\n  192.0.2.1: Atlantis\n")); err == nil {
		t.Fatal("unknown city must fail")
	}
}
