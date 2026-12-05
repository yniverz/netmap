package monitor

import (
	"net"
	"net/url"
	"slices"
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
//   - service: every domain end to end, every 2 minutes (every minute while it fails) – the certificate and
//     "this service works in the proxy". Its alerts are held back while its front door or backend is down.
//
// Port checks of map boxes (service chips) that a backend check covers are dropped.

// Layers.
const (
	LayerFront   = "front"
	LayerBackend = "backend"
	LayerService = "service"
	// LayerPublic: a site's (or a server's) public address, from where NetBird sees its peers connect
	LayerPublic = "public"
	// LayerDNS: a site's (or server's) public DNS name (overlay public_name), checked against the public
	// address NetBird sees – catches a dynamic DNS name left on an old address. Generous: see dnsDownAfter.
	LayerDNS = "dns"
)

// ServiceInterval is how often a domain is checked end to end (seconds).
const ServiceInterval = 120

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
			var only []string
			if ok, known, why := reach.tcp(t.Host, t.Port); !known {
				runner = m.runnerFor(t.Host)
				if runner == "" {
					if only = m.probesIn(t.Host); len(only) == 0 {
						unchecked = append(unchecked, Unchecked{Service: s.ID, Domain: s.Domain, Target: addr, Reason: "not reachable from netmap (outside NETMAP_LOCAL_NETS, no probe)"})
						continue
					}
					runner = Probe
				}
			} else if !ok {
				// netmap may not reach it – a probe sitting in that network checks it from there (no policy needed)
				if only = m.probesIn(t.Host); len(only) == 0 {
					unchecked = append(unchecked, Unchecked{Service: s.ID, Domain: s.Domain, Target: addr, Reason: why})
					continue
				}
				runner = Probe
			}
			b := &Check{Spec: checks.Spec{ID: "be:" + s.Domain + "@" + addr, Kind: checks.Backend, Target: proto + "://" + addr + "/"},
				Name: s.Domain + " → " + addr, Runner: runner, Service: s.ID, Node: t.Node, Layer: LayerBackend, onlyProbes: only}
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

// derivePublic adds a ping (and so a traceroute) per public address that servers and gateways connect to
// NetBird from: a site's NAT address (shared by its peers) or a server's own address. Laptops and phones are
// left out (their addresses are wherever they are). Named after the site the first peer sits in, so the
// check keeps its history when the address changes. An address that has never answered (ICMP blocked at the
// router) shows as unknown and doesn't alert – its traceroute still records the path.
//
// A site or server with a public_name in the overlay also gets a DNS check: the name has to point at one of
// the addresses NetBird sees its peers connect from. A public_name nothing connects from (a site whose
// gateways reach NetBird over the LAN) gives the address check itself, pinging the name.
//
// A site's public address is its router's outside: when the site has exactly one router box, both checks are
// shown there instead of on the first peer behind it.
func (m *Monitor) derivePublic(md *model.Model, add func(*Check), place func(string) []string) {
	atRouter := siteRouter(md)
	byIP := map[string][]*model.Node{}
	for _, n := range md.Nodes {
		if n.Kind == "peer" && n.PublicIP != "" && !n.NoMonitor && !model.ClientOS(n.OS) {
			byIP[n.PublicIP] = append(byIP[n.PublicIP], n)
		}
	}
	ips := make([]string, 0, len(byIP))
	for ip := range byIP {
		ips = append(ips, ip)
	}
	sort.Strings(ips)
	publicName := publicNamer(md)
	type named struct {
		label, node string
		ips         []string
	}
	names := map[string]*named{}
	var order []string
	used := map[string]bool{}
	uniq := func(id string) string {
		for i, base := 2, id; used[id]; i++ {
			id = base + "-" + strconv.Itoa(i)
		}
		used[id] = true
		return id
	}
	for _, ip := range ips {
		ns := byIP[ip]
		sort.Slice(ns, func(i, j int) bool { return ns[i].ID < ns[j].ID })
		name := ns[0].Label
		if g := place(ns[0].ID); len(g) > 0 {
			name = g[0]
		}
		pub := &Check{Spec: checks.Spec{ID: uniq("pub:" + slug(name)), Kind: checks.Ping, Target: ip}, Name: name + " public address", Runner: Server,
			Node: atRouter(ns[0].ID), Layer: LayerPublic}
		add(pub)
		for _, n := range ns {
			pn, _, _ := publicName(n.ID)
			if pn == "" {
				continue
			}
			x := names[pn]
			if x == nil {
				x = &named{label: name, node: atRouter(ns[0].ID)}
				names[pn] = x
				order = append(order, pn)
			}
			if !slices.Contains(x.ips, ip) {
				x.ips = append(x.ips, ip)
			}
			if pub.PublicName == "" {
				pub.PublicName = pn
			}
		}
	}
	// public names nothing connects from: the name is all there is to find the address
	var owners []string
	ownerLabel := map[string]string{}
	for _, c := range md.Containers {
		if c.PublicName != "" && names[c.PublicName] == nil {
			owners, ownerLabel[c.ID] = append(owners, c.ID), c.Label
		}
	}
	for _, n := range md.Nodes {
		if n.PublicName != "" && names[n.PublicName] == nil {
			owners, ownerLabel[n.ID] = append(owners, n.ID), n.Label
		}
	}
	for _, id := range owners {
		pn, _, _ := publicName(id)
		if names[pn] != nil {
			continue // two boxes naming the same host: one check
		}
		names[pn] = &named{}
		label := ownerLabel[id]
		add(&Check{Spec: checks.Spec{ID: uniq("pub:" + slug(label)), Kind: checks.Ping, Target: pn}, Name: label + " public address", Runner: Server,
			Node: atRouter(id), Layer: LayerPublic, PublicName: pn})
	}
	for _, pn := range order {
		x := names[pn]
		sort.Strings(x.ips)
		add(&Check{Spec: checks.Spec{ID: uniq("dns:" + slug(pn)), Kind: checks.DNS, Target: pn, Expect: x.ips, Interval: dnsInterval},
			Name: x.label + " DNS name (" + pn + ")", Runner: Server, Node: x.node, Layer: LayerDNS})
	}
}

// siteRouter returns a function mapping a box to the router box of the site it sits in (outermost box of kind
// site), or to itself when that site has no router box or more than one.
func siteRouter(md *model.Model) func(id string) string {
	conts := map[string]*model.Container{}
	for i := range md.Containers {
		conts[md.Containers[i].ID] = &md.Containers[i]
	}
	nodes := map[string]*model.Node{}
	for _, n := range md.Nodes {
		nodes[n.ID] = n
	}
	siteOf := func(id string) string {
		site, in := "", ""
		if n := nodes[id]; n != nil {
			in = n.In
		} else if c := conts[id]; c != nil {
			if c.Kind == "site" {
				site = c.ID
			}
			in = c.In
		}
		for seen := 0; in != "" && seen < 64; seen++ {
			if c := conts[in]; c != nil {
				if c.Kind == "site" {
					site = c.ID
				}
				in = c.In
			} else if n := nodes[in]; n != nil {
				in = n.In
			} else {
				break
			}
		}
		return site
	}
	routers := map[string][]string{}
	for _, n := range md.Nodes {
		if n.Kind == "router" {
			if s := siteOf(n.ID); s != "" {
				routers[s] = append(routers[s], n.ID)
			}
		}
	}
	return func(id string) string {
		if r := routers[siteOf(id)]; len(r) == 1 {
			return r[0]
		}
		return id
	}
}

// DNS checks run every 2 minutes and alert only after 30 minutes of pointing elsewhere: dynamic DNS updaters
// run every few minutes, some much less often, and an address change takes them a while to follow.
const (
	dnsInterval  = 120
	dnsDownAfter = 30 * 60 / dnsInterval
)

// downAfter is how many failed checks in a row make a check down.
func downAfter(c *Check, s *Settings) int {
	if c.Layer == LayerDNS {
		return max(s.DownAfter, dnsDownAfter)
	}
	return s.DownAfter
}

// publicNamer finds the public_name that applies to a map object: its own, or the nearest box around it.
func publicNamer(md *model.Model) func(id string) (name, owner, label string) {
	conts := map[string]*model.Container{}
	for i := range md.Containers {
		conts[md.Containers[i].ID] = &md.Containers[i]
	}
	nodes := map[string]*model.Node{}
	for _, n := range md.Nodes {
		nodes[n.ID] = n
	}
	return func(id string) (string, string, string) {
		for seen := 0; id != "" && seen < 64; seen++ {
			if n := nodes[id]; n != nil {
				if n.PublicName != "" {
					return n.PublicName, n.ID, n.Label
				}
				id = n.In
			} else if c := conts[id]; c != nil {
				if c.PublicName != "" {
					return c.PublicName, c.ID, c.Label
				}
				id = c.In
			} else {
				break
			}
		}
		return "", "", ""
	}
}
