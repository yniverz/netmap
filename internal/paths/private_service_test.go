package paths

import (
	"slices"
	"strings"
	"testing"
)

func TestServiceReaches(t *testing.T) {
	cases := []struct {
		auth, access string
		want         bool
	}{
		{"none", "", true},
		{"sso", "", false},
		{"sso", "bypass", true},
		{"mixed", "", false},
		{"private", "", false},
		{"private", "bypass", false}, // the proxy answers 404 on the public path before any target rule
	}
	for _, c := range cases {
		if got := serviceReaches(c.auth, c.access); got != c.want {
			t.Errorf("serviceReaches(%q, %q) = %v, want %v", c.auth, c.access, got, c.want)
		}
	}
}

// a NetBird-only service's public check only gets the proxy's 404: its path must end at the proxy, so a fine
// result never vouches for the gateway, box or backend behind it (nor for the SSO sign-in)
func TestPrivateServicePathEndsAtProxy(t *testing.T) {
	b, _ := testCore(t)
	b.mu.Lock()
	defer b.mu.Unlock()
	b.topo.Services = append(b.topo.Services, &Service{Domain: "inside.example.com", Cluster: "main.proxy.example", Mode: "http",
		Auth: "private", Reaches: serviceReaches("private", ""), Monitor: true, Instance: []string{"proxyhost"},
		Backend: &Backend{Host: "apps", Addr: "10.10.4.20", Port: 9100, Proto: "http"}})
	b.topo.Index()
	b.replan()
	n := 0
	for _, tk := range b.tasks {
		if tk.Kind != KService || tk.Subject != "inside.example.com" {
			continue
		}
		n++
		if len(tk.Path) < 2 || tk.Path[len(tk.Path)-2] != "proxy:main.proxy.example" || tk.Path[len(tk.Path)-1] != "svc:inside.example.com" {
			t.Fatalf("%s: path %v, want it to end proxy -> svc", tk.Key(), tk.Path)
		}
		for _, c := range tk.Path {
			if strings.HasPrefix(c, "backend:") || strings.HasPrefix(c, "auth:") || c == "box:apps" || strings.HasPrefix(c, "gw:") && slices.Index(tk.Path, c) > slices.Index(tk.Path, "proxy:main.proxy.example") {
				t.Fatalf("%s: path %v reaches past the proxy (%s)", tk.Key(), tk.Path, c)
			}
		}
	}
	if n == 0 {
		t.Fatal("no service check planned for the NetBird-only service")
	}
}
