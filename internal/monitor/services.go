package monitor

import (
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/yniverz/netmap/internal/checks"
	"github.com/yniverz/netmap/internal/model"
)

// Reverse-proxy services are checked in three layers, all derived from NetBird's service list:
//
//   - front: the proxy cluster's public path, once per cluster, every minute – through one of its services
//     that the proxy answers itself (an SSO-protected one: the login redirect never touches a backend);
//   - backend: every service target, requested directly from netmap the way the proxy would, every minute –
//     only where netmap may reach it (local network, or a NetBird policy for netmap's own peer);
//   - service: every domain end to end, every 10 minutes (sooner while it fails) – the certificate and
//     "this service works in the proxy". Its alerts are held back while its front door or backend is down.
//
// Port checks of map boxes (service chips) that a backend check covers are dropped.

// Layers.
const (
	LayerFront   = "front"
	LayerBackend = "backend"
	LayerService = "service"
)

// ServiceInterval is how often a domain is checked end to end (seconds).
const ServiceInterval = 600

// Unchecked is a service target netmap can't check directly, and why.
type Unchecked struct {
	Service string `json:"service"`
	Domain  string `json:"domain"`
	Target  string `json:"target"`
	Reason  string `json:"reason"`
}

func (m *Monitor) deriveServices(md *model.Model, add func(*Check)) []Unchecked {
	reach := newReacher(md)
	var unchecked []Unchecked
	front := map[string]*Check{} // cluster -> front-door check
	e2e := map[string]*Check{}   // domain -> end-to-end check
	var svcs []model.Service
	for _, s := range md.Services {
		if s.Enabled && (s.Mode == "" || s.Mode == "http") && !s.NoMonitor {
			svcs = append(svcs, s)
		}
	}
	sort.Slice(svcs, func(i, j int) bool { return svcs[i].Domain < svcs[j].Domain })
	// the front door of each cluster: an SSO service if there is one (the proxy answers it alone)
	pick := map[string]string{}
	for _, s := range svcs {
		if s.Private {
			continue
		}
		if cur, ok := pick[s.Cluster]; !ok || s.Auth == "sso" && svcAuth(svcs, cur) != "sso" {
			pick[s.Cluster] = s.Domain
		}
	}
	webGroup := func(d string) []string { return []string{"Web services", parentDomain(d)} }
	for _, s := range svcs {
		// end to end (or the front door)
		r := Server
		if s.Private {
			r = Probe // only reachable inside the mesh: a probe there (or nobody)
			if !m.HasProbes() {
				r = ""
			}
		}
		c := &Check{Spec: checks.Spec{ID: "svc:" + s.Domain, Kind: checks.HTTP, Target: "https://" + s.Domain + "/", Interval: ServiceInterval},
			Name: s.Domain, Runner: r, Service: s.ID, Layer: LayerService, Group: webGroup(s.Domain)}
		if pick[s.Cluster] == s.Domain {
			c.Layer, c.Interval = LayerFront, 60
			c.Name = "Proxy front door " + s.Cluster + " (via " + s.Domain + ")"
			front[s.Cluster] = c
		}
		add(c)
		e2e[s.Domain] = c
		// backends
		seen := map[string]bool{}
		for _, t := range s.Targets {
			if !t.Enabled || t.Host == "" || t.Port <= 0 {
				continue
			}
			addr := net.JoinHostPort(t.Host, strconv.Itoa(t.Port))
			if seen[addr] {
				continue
			}
			seen[addr] = true
			proto := t.Proto
			if proto != "https" {
				proto = "http"
			}
			runner := Server
			if ok, known, why := reach.tcp(t.Host, t.Port); !known {
				runner = m.runnerFor(t.Host)
				if runner == "" {
					unchecked = append(unchecked, Unchecked{Service: s.ID, Domain: s.Domain, Target: addr, Reason: "not reachable from netmap (outside NETMAP_LOCAL_NETS, no probe)"})
					continue
				}
			} else if !ok {
				unchecked = append(unchecked, Unchecked{Service: s.ID, Domain: s.Domain, Target: addr, Reason: why})
				continue
			}
			b := &Check{Spec: checks.Spec{ID: "be:" + s.Domain + "@" + addr, Kind: checks.Backend, Target: proto + "://" + addr + "/"},
				Name: s.Domain + " → " + addr, Runner: runner, Service: s.ID, Node: t.Node, Layer: LayerBackend}
			if s.PassHost {
				b.Host = s.Domain
			}
			if t.Node == "" {
				b.Group = webGroup(s.Domain)
			}
			add(b)
		}
	}
	for _, s := range svcs {
		if f := front[s.Cluster]; f != nil {
			if c := e2e[s.Domain]; c != nil && c != f {
				c.front = f.ID
			}
		}
	}
	return unchecked
}

func svcAuth(svcs []model.Service, domain string) string {
	for _, s := range svcs {
		if s.Domain == domain {
			return s.Auth
		}
	}
	return ""
}

// dropCoveredPorts removes port checks of map boxes whose host:port a backend check already requests.
func dropCoveredPorts(out map[string]*Check) {
	covered := map[string]bool{}
	for _, c := range out {
		if c.Kind == checks.Backend {
			if u, err := neturl(c.Target); err == nil {
				covered[u] = true
			}
		}
	}
	for id, c := range out {
		if strings.HasPrefix(id, "tcp:") && covered[net.JoinHostPort(c.Target, strconv.Itoa(c.Port))] {
			delete(out, id)
		}
	}
}

// neturl returns host:port of "proto://host:port/".
func neturl(s string) (string, error) {
	u, err := url.Parse(s)
	if err != nil {
		return "", err
	}
	return u.Host, nil
}
