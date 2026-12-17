// Package paths is netmap's path-oriented monitoring (see docs/paths.md): a topology of sites, hosts and
// services built from the map model, a plan of checks per probe where every check is a path through named
// components, a judgement per path, and a diagnosis that finds the fewest components explaining what fails.
package paths

import (
	"net/netip"
	"slices"
	"sort"
	"strings"

	"github.com/yniverz/netmap/internal/model"
	"github.com/yniverz/netmap/internal/overlay"
)

// Host roles.
const (
	RoleInfra        = "infra"        // judged and notified
	RoleIntermittent = "intermittent" // may be off: shown, never notified
	RoleClient       = "client"       // laptops, phones: presence only, never checked
	RoleIgnore       = "ignore"       // not checked at all
)

// Site is a place with its own LAN and internet connection.
type Site struct {
	ID          string    `json:"id"`
	Label       string    `json:"label"`
	PublicIP    string    `json:"public_ip,omitempty"`    // where NetBird sees its peers connect from
	PublicName  string    `json:"public_name,omitempty"`  // overlay public_name
	Location    []float64 `json:"location,omitempty"`     // latitude, longitude (overlay location), for the route map
	PublicCheck string    `json:"public_check,omitempty"` // how to test the public address: "ping" (default) or "tcp <port>"
	// PublicCheckSet: the overlay says how (otherwise the core learns it)
	PublicCheckSet bool     `json:"public_check_set,omitempty"`
	Router         string   `json:"router,omitempty"`   // host id of its router box (kind router), if known
	Gateways       []string `json:"gateways,omitempty"` // host ids of its NetBird routing peers
	Ranges         []string `json:"ranges,omitempty"`   // LAN ranges (subnet resources)
	External       bool     `json:"external,omitempty"` // a provider box (no NetBird network), e.g. a VPS
}

// Host is a box with an address: something that can be pinged or that serves.
type Host struct {
	ID      string `json:"id"`
	Label   string `json:"label"`
	Site    string `json:"site,omitempty"` // "" = outside every site (internet)
	Kind    string `json:"kind"`           // peer | device | router | external
	Address string `json:"address,omitempty"`
	MeshIP  string `json:"mesh_ip,omitempty"`
	Role    string `json:"role"`
	Off     bool   `json:"off,omitempty"`     // a stopped Proxmox guest
	Gateway bool   `json:"gateway,omitempty"` // a routing peer of its site
	Online  bool   `json:"online,omitempty"`  // peers: NetBird connected
	OS      string `json:"os,omitempty"`
	NoCheck bool   `json:"no_check,omitempty"` // overlay monitor: false
}

// Backend is one target of a service: a host and port.
type Backend struct {
	Host   string `json:"host"` // host id ("" when the address has no box)
	Addr   string `json:"addr"`
	Port   int    `json:"port"`
	Proto  string `json:"proto"` // http | https | tcp
	Direct bool   `json:"direct,omitempty"`
}

// Service is a NetBird reverse-proxy service.
type Service struct {
	Domain  string    `json:"domain"`
	Cluster string    `json:"cluster"`
	Mode    string    `json:"mode"`              // http | tcp | tls | udp
	Port    int       `json:"port,omitempty"`    // L4: the port the proxy instances listen on
	Allowed []string  `json:"allowed,omitempty"` // L4: source ranges
	Backend *Backend  `json:"backend,omitempty"` // the target "/" (http) or the only target (L4)
	Then    []Backend `json:"then,omitempty"`    // continues_to: what the backend passes on to
	Reaches bool      `json:"reaches"`           // an anonymous request to "/" reaches the backend (no SSO in front, not NetBird only)
	Monitor bool      `json:"monitor"`           // service_hints monitor: false switches it off
	// NoBackendCheck: service_hints backend_check: false – its backend isn't checked directly (end to end still is)
	NoBackendCheck bool     `json:"no_backend_check,omitempty"`
	Auth           string   `json:"auth"`                // sso | none | mixed | other
	Instance       []string `json:"instances,omitempty"` // host ids running this cluster
}

// Topology is what the planner works on.
type Topology struct {
	Sites    []*Site          `json:"sites"`
	Hosts    map[string]*Host `json:"hosts"`
	Services []*Service       `json:"services"`
	// Entry is the public way in: host ids from the internet to the proxy host (e.g. edge, proxy host).
	Entry []string `json:"entry,omitempty"`
	// Clusters: cluster name -> host ids running an instance
	Clusters map[string][]string `json:"clusters"`
	Anchors  []string            `json:"anchors"`
	Extras   []Extra             `json:"extras,omitempty"`
	// ISP: site id -> the first router of its internet provider (learned from the traceroutes)
	ISP map[string]string `json:"isp,omitempty"`
	// Skip: check keys (id|probe) the core stopped running (see Core.backendSkips)
	Skip   map[string]bool `json:"-"`
	site   map[string]*Site
	byAddr map[string]string
}

// Extra is an overlay extra check: kind target as "name" [at box] [from where].
type Extra struct {
	Name   string `json:"name"`
	Kind   string `json:"kind"`
	Target string `json:"target"`
	Port   int    `json:"port,omitempty"`
	At     string `json:"at,omitempty"`   // host id it belongs to
	From   string `json:"from,omitempty"` // "" = the core's site, "all", "outside" (sites other than At's) or a site id
}

// DefaultAnchors are internet reference hosts every probe pings.
var DefaultAnchors = []string{"1.1.1.1", "9.9.9.9", "8.8.8.8"}

var clientOS = []string{"darwin", "ios", "android", "windows"}

// Index rebuilds the lookup maps (after building a topology by hand).
func (t *Topology) Index() *Topology {
	t.site, t.byAddr = map[string]*Site{}, map[string]string{}
	for _, s := range t.Sites {
		t.site[s.ID] = s
	}
	for id, h := range t.Hosts {
		if h.Address != "" {
			t.byAddr[h.Address] = id
		}
		if h.MeshIP != "" {
			t.byAddr[h.MeshIP] = id
		}
	}
	return t
}

// Site returns a site by id.
func (t *Topology) Site(id string) *Site { return t.site[id] }

// HostByAddr finds the host with that LAN or mesh address.
func (t *Topology) HostByAddr(a string) *Host {
	if id, ok := t.byAddr[a]; ok {
		return t.Hosts[id]
	}
	return nil
}

// SiteOfAddr: the site whose LAN range holds the address.
func (t *Topology) SiteOfAddr(a string) string {
	ip, err := netip.ParseAddr(a)
	if err != nil {
		return ""
	}
	best, bits := "", -1
	for _, s := range t.Sites {
		for _, r := range s.Ranges {
			p, err := netip.ParsePrefix(r)
			if err == nil && p.Contains(ip) && p.Bits() > bits {
				best, bits = s.ID, p.Bits()
			}
		}
	}
	return best
}

// BuildTopology derives the topology from the map model (and the lean overlay's monitoring keys).
func BuildTopology(m *model.Model, ov *overlay.Overlay) *Topology {
	t := &Topology{Hosts: map[string]*Host{}, Clusters: map[string][]string{}, site: map[string]*Site{}, byAddr: map[string]string{}}
	var lean *overlay.Lean
	if ov != nil {
		lean = ov.Lean
	}
	conts := map[string]*model.Container{}
	for i := range m.Containers {
		conts[m.Containers[i].ID] = &m.Containers[i]
	}
	nodes := map[string]*model.Node{}
	for _, n := range m.Nodes {
		nodes[n.ID] = n
	}
	parent := func(id string) string {
		if c, ok := conts[id]; ok {
			return c.In
		}
		if n, ok := nodes[id]; ok {
			return n.In
		}
		return ""
	}
	siteOf := func(id string) string {
		for i := 0; id != "" && i < 64; i++ {
			if c, ok := conts[id]; ok && c.Kind == "site" {
				return c.ID
			}
			id = parent(id)
		}
		return ""
	}
	// hostOf: the box a chip/service node lives in – its nearest ancestor that is a host, or (services drawn
	// beside their host) the host whose id prefixes it ("<host>-<service>")
	var hostOf func(id string) string
	hostOf = func(id string) string {
		orig := id
		for i := 0; id != "" && i < 64; i++ {
			if n, ok := nodes[id]; ok && n.Kind != "service" && n.Kind != "proxy" {
				if n.ID == "internet" {
					return ""
				}
				return n.ID
			}
			if c, ok := conts[id]; ok && c.Kind == "host" && t.Hosts[id] != nil {
				return id
			}
			id = parent(id)
		}
		best := ""
		for hid := range t.Hosts {
			if strings.HasPrefix(orig, hid+"-") && len(hid) > len(best) {
				best = hid
			}
		}
		return best
	}

	// sites
	leanSites := map[string]overlay.LeanSite{}
	if lean != nil {
		for _, s := range lean.Sites {
			leanSites[strings.ToLower(s.Name)] = s
		}
	}
	netOfSite := map[string]*model.Network{}
	for _, c := range m.Containers {
		if c.Kind != "site" || c.ID == "roaming" {
			continue
		}
		s := &Site{ID: c.ID, Label: c.Label, PublicName: c.PublicName, PublicCheck: "ping", External: true, Location: c.Location}
		if ls, ok := leanSites[strings.ToLower(c.Label)]; ok && ls.PublicCheck != "" {
			s.PublicCheck, s.PublicCheckSet = ls.PublicCheck, true
		}
		t.Sites = append(t.Sites, s)
		t.site[s.ID] = s
	}
	// a site's NetBird network: the one whose subnet resources sit in it (the map places them there)
	for i := range m.Networks {
		nw := &m.Networks[i]
		for _, r := range nw.Resources {
			if r.Type != "subnet" {
				continue
			}
			sid := siteOf(r.Node)
			if s := t.site[sid]; s != nil {
				s.Ranges = append(s.Ranges, r.Address)
				s.External = false
				netOfSite[sid] = nw
			}
		}
	}
	roles := map[string]string{}
	if lean != nil {
		for k, v := range lean.Roles {
			roles[strings.ToLower(k)] = v
		}
	}

	// hosts
	for _, n := range m.Nodes {
		switch n.Kind {
		case "peer", "device", "router", "external":
		default:
			continue
		}
		if n.Kind == "external" && n.Address == "" {
			continue // "Internet", a DNS provider: nothing to check
		}
		h := &Host{ID: n.ID, Label: n.Label, Kind: n.Kind, Site: siteOf(n.ID), Address: n.Address, MeshIP: n.IP,
			Role: RoleInfra, Off: n.Status != "", Online: n.Connected, OS: n.OS, NoCheck: n.NoMonitor}
		if h.Site == "" && n.In != "" {
			// a provider box ("Vultr") is a site container too; anything else outside sites is internet
			h.Site = ""
		}
		if n.Kind == "peer" {
			os := strings.ToLower(n.OS)
			for _, c := range clientOS {
				if strings.HasPrefix(os, c) {
					h.Role = RoleClient
				}
			}
			if siteOf(n.ID) == "roaming" || strings.HasPrefix(n.In, "roaming") {
				h.Role, h.Site = RoleClient, ""
			}
		}
		if r, ok := roles[strings.ToLower(n.Label)]; ok {
			h.Role = r
		} else if r, ok := roles[n.ID]; ok {
			h.Role = r
		}
		t.Hosts[h.ID] = h
		if h.Address != "" {
			t.byAddr[h.Address] = h.ID
		}
		if h.MeshIP != "" {
			t.byAddr[h.MeshIP] = h.ID
		}
		if n.Kind == "router" && h.Site != "" && t.site[h.Site] != nil && t.site[h.Site].Router == "" {
			t.site[h.Site].Router = h.ID
		}
	}
	// Proxmox nodes are containers on the map; their address comes from a NetBird host resource
	for _, nw := range m.Networks {
		for _, r := range nw.Resources {
			c, ok := conts[r.Node]
			if r.Type != "host" || !ok || c.Kind != "host" || t.Hosts[c.ID] != nil {
				continue
			}
			addr, _, _ := strings.Cut(r.Address, "/")
			h := &Host{ID: c.ID, Label: c.Label, Kind: "device", Site: siteOf(c.ID), Address: addr, Role: RoleInfra}
			if r, ok := roles[strings.ToLower(c.Label)]; ok {
				h.Role = r
			}
			t.Hosts[h.ID] = h
			t.byAddr[addr] = h.ID
		}
	}
	// a host whose site container is "roaming" or none but whose address is in a site range: place it
	for _, h := range t.Hosts {
		if h.Site == "" && h.Role != RoleClient && h.Address != "" {
			h.Site = t.SiteOfAddr(h.Address)
		}
	}
	for id, nw := range netOfSite {
		for _, r := range nw.Routers {
			if h := t.Hosts[r]; h != nil {
				h.Gateway = true
				t.site[id].Gateways = append(t.site[id].Gateways, r)
			}
		}
	}
	// public address: the address NetBird sees the site's peers connect from (most common)
	for _, s := range t.Sites {
		count := map[string]int{}
		for _, n := range m.Nodes {
			if n.Kind == "peer" && n.PublicIP != "" && t.Hosts[n.ID] != nil && t.Hosts[n.ID].Site == s.ID && t.Hosts[n.ID].Role != RoleClient {
				count[n.PublicIP]++
			}
		}
		best := 0
		for ip, c := range count {
			if c > best || (c == best && ip < s.PublicIP) {
				s.PublicIP, best = ip, c
			}
		}
		if s.PublicName == "" {
			for _, h := range t.Hosts {
				if h.Site == s.ID {
					if n := nodes[h.ID]; n != nil && n.PublicName != "" {
						s.PublicName = n.PublicName
					}
				}
			}
		}
	}

	// clusters: overlay proxy_cluster boxes, and the box of the NetBird proxy (netbird_proxy) for the clusters
	// that have no marked instance
	for _, pi := range m.ProxyInstances {
		if h := hostOf(pi.Box); h != "" && !slices.Contains(t.Clusters[pi.Cluster], h) {
			t.Clusters[pi.Cluster] = append(t.Clusters[pi.Cluster], h)
		}
	}
	proxyHost := hostOf(m.Entry.Proxy)
	for _, sv := range m.Services {
		if _, ok := t.Clusters[sv.Cluster]; !ok && sv.Cluster != "" && proxyHost != "" {
			t.Clusters[sv.Cluster] = []string{proxyHost}
		}
	}
	// entry: hosts along the public path (internet → … → proxy host)
	for _, seg := range m.Entry.Public {
		for _, id := range seg[:2] {
			if h := hostOf(id); h != "" && !slices.Contains(t.Entry, h) {
				t.Entry = append(t.Entry, h)
			}
		}
	}
	if proxyHost != "" && !slices.Contains(t.Entry, proxyHost) {
		t.Entry = append(t.Entry, proxyHost)
	}

	// services
	hints := map[string]overlay.ServiceHint{}
	if lean != nil {
		hints = lean.ServiceHints
	} else if ov != nil {
		hints = ov.Services.Hints
	}
	backendOf := func(tg model.Target) *Backend {
		b := &Backend{Host: hostOf(tg.Node), Addr: tg.Host, Port: tg.Port, Proto: tg.Proto, Direct: tg.Direct}
		if b.Host == "" {
			b.Host = t.byAddr[tg.Host]
		}
		return b
	}
	for _, sv := range m.Services {
		if !sv.Enabled {
			continue
		}
		s := &Service{Domain: sv.Domain, Cluster: sv.Cluster, Mode: sv.Mode, Port: sv.ListenPort, Allowed: sv.AllowedCIDRs,
			Auth: sv.Auth, Monitor: true, Instance: t.Clusters[sv.Cluster]}
		if s.Mode == "" {
			s.Mode = "http"
		}
		var root *model.Target
		for i := range sv.Targets {
			tg := &sv.Targets[i]
			if !tg.Enabled {
				continue
			}
			if tg.Path == "" || tg.Path == "/" || s.Mode != "http" {
				root = tg
				break
			}
		}
		if root != nil {
			s.Backend = backendOf(*root)
			s.Reaches = serviceReaches(sv.Auth, root.Access)
			for _, then := range root.Then {
				if n := nodes[then]; n != nil && n.Endpoint != "" {
					host, port := splitHostPort(n.Endpoint)
					s.Then = append(s.Then, Backend{Host: hostOf(then), Addr: host, Port: port, Proto: "tcp"})
				}
			}
			// no hint: a header-routed proxy behind the target (detour) says where it goes on to
			if len(s.Then) == 0 && root.Next != "" {
				if b, ok := nextHop(root.Next); ok {
					b.Host = t.byAddr[b.Addr]
					s.Then = append(s.Then, b)
				}
			}
		}
		if h, ok := hints[sv.Domain]; ok && h.Monitor != nil && !*h.Monitor {
			s.Monitor = false
		}
		if h, ok := hints[sv.Domain]; ok && h.BackendCheck != nil && !*h.BackendCheck {
			s.NoBackendCheck = true
		}
		t.Services = append(t.Services, s)
	}
	sort.Slice(t.Services, func(i, j int) bool { return t.Services[i].Domain < t.Services[j].Domain })

	t.Anchors = DefaultAnchors
	if lean != nil {
		if len(lean.Anchors) > 0 {
			t.Anchors = lean.Anchors
		}
		for i, c := range lean.Checks {
			e := Extra{Name: c.Name, Kind: c.Kind, Target: c.Target, Port: c.Port}
			if i < len(lean.CheckAt) && lean.CheckAt[i] != "" {
				e.At = resolveBox(lean.CheckAt[i], nodes, conts, hostOf)
			}
			if i < len(lean.CheckFrom) {
				e.From = lean.CheckFrom[i]
			}
			t.Extras = append(t.Extras, e)
		}
	}
	return t
}

// resolveBox turns an overlay reference ("nb-control/traefik", "Docker", "Weiterdingen") into a host id or
// a site id.
func resolveBox(ref string, nodes map[string]*model.Node, conts map[string]*model.Container, hostOf func(string) string) string {
	ref = strings.TrimSpace(ref)
	if i := strings.Index(ref, "/"); i > 0 {
		ref = ref[:i]
	}
	ref = strings.Fields(ref)[0]
	for id, n := range nodes {
		if strings.EqualFold(n.Label, ref) || strings.EqualFold(id, ref) {
			if h := hostOf(id); h != "" {
				return h
			}
		}
	}
	for id, c := range conts {
		if strings.EqualFold(c.Label, ref) || strings.EqualFold(id, ref) {
			return id
		}
	}
	return ""
}

func splitHostPort(s string) (string, int) {
	i := strings.LastIndex(s, ":")
	if i < 0 {
		return s, 0
	}
	p := 0
	for _, c := range s[i+1:] {
		if c < '0' || c > '9' {
			return s, 0
		}
		p = p*10 + int(c-'0')
	}
	return s[:i], p
}

// nextHop reads "http://10.0.0.5:3009/base" (the first of a list, options after ";" ignored) as a backend.
func nextHop(u string) (Backend, bool) {
	u = strings.TrimSpace(strings.SplitN(strings.SplitN(u, ",", 2)[0], ";", 2)[0])
	scheme, rest, ok := strings.Cut(u, "://")
	if !ok {
		return Backend{}, false
	}
	hp := strings.SplitN(rest, "/", 2)[0]
	host, port := splitHostPort(hp)
	if port == 0 {
		port = 80
		if scheme == "https" {
			port = 443
		}
	}
	if host == "" {
		return Backend{}, false
	}
	return Backend{Addr: host, Port: port, Proto: "tcp"}, true
}

// serviceReaches: an anonymous request to "/" over the public path is passed to the target. Not for NetBird-only
// services: the proxy answers those with 404 itself, so a fine check says nothing about the target, the gateway or
// the box behind it (only the backend checks from inside the site do).
func serviceReaches(auth, rootAccess string) bool {
	if auth == "private" {
		return false
	}
	return auth == "none" || rootAccess == "bypass"
}
