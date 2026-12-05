package overlay

import (
	"os"
	"testing"
)

const leanSample = `
sites:
  Home: { network: Home0 }
hosts:
  router: { label: Router, address: 10.20.0.1, kind: router }
  shop:   { label: Shop, address: 203.0.113.5, group: Cloud }
extend:
  vps:
    site: Cloud
    parts: [traefik, frps]
no_ping: [sidecar]
entry:
  public: [internet, vps/traefik, gw/traefik]
flows:
  Relay:
    - "[a, b] → c (lan)"
    - c -> internet
checks:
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
	if _, err := Parse([]byte("sites:\n  X: { network: N, colour: red }\n")); err == nil {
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
