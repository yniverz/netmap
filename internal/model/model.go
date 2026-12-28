// Package model merges a NetBird snapshot with the overlay into what the browser draws.
package model

import (
	"fmt"
	"maps"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/yniverz/netmap/internal/layout"
	"github.com/yniverz/netmap/internal/netbird"
	"github.com/yniverz/netmap/internal/overlay"
	"github.com/yniverz/netmap/internal/proxmox"
)

type Model struct {
	Meta       Meta        `json:"meta"`
	Containers []Container `json:"containers"`
	Nodes      []*Node     `json:"nodes"`
	Links      [][2]string `json:"links"`
	Groups     []Group     `json:"groups"`
	Networks   []Network   `json:"networks"`
	Policies   []Policy    `json:"policies"`
	Routes     []Route     `json:"routes"`
	Services   []Service   `json:"services"`
	Zones      []Zone      `json:"zones"`
	Flows      []Flow      `json:"flows"`
	Entry      Entry       `json:"entry"`
	Findings   []Finding   `json:"findings"`
	// ProxyInstances: boxes the overlay marks as running an instance of a NetBird proxy cluster (proxy_cluster) –
	// where its L4 services listen
	ProxyInstances []ProxyInstance `json:"proxy_instances,omitempty"`
}

// ProxyInstance is one reverse-proxy instance of a cluster: the box it runs on and the address its L4 ports
// listen on.
type ProxyInstance struct {
	Cluster string `json:"cluster"`
	Box     string `json:"box"`
	Label   string `json:"label"`
	Address string `json:"address,omitempty"`
}

type Meta struct {
	Title     string    `json:"title"`
	W         float64   `json:"w"`
	H         float64   `json:"h"`
	FetchedAt time.Time `json:"fetched_at"`
}

type Rect struct {
	X float64 `json:"x"`
	Y float64 `json:"y"`
	W float64 `json:"w"`
	H float64 `json:"h"`
}

type Container struct {
	ID    string `json:"id"`
	Kind  string `json:"kind"` // site | host | plain
	Label string `json:"label,omitempty"`
	Sub   string `json:"sub,omitempty"`
	Note  string `json:"note,omitempty"`
	In    string `json:"in,omitempty"`
	// PublicName: the DNS name this site is reached by from outside (overlay public_name)
	PublicName string `json:"public_name,omitempty"`
	// Location: latitude, longitude of the site (overlay location), for the route map
	Location []float64 `json:"location,omitempty"`
	Rect
}

type Node struct {
	ID     string `json:"id"`
	Kind   string `json:"kind"` // peer | proxy | device | service | external | subnet | router
	Label  string `json:"label"`
	Sub    string `json:"sub,omitempty"`
	Note   string `json:"note,omitempty"`
	In     string `json:"in,omitempty"`
	Layout string `json:"layout,omitempty"` // "top" when it has children
	Rect
	// peers only
	PeerID       string    `json:"peer_id,omitempty"`
	IP           string    `json:"ip,omitempty"`
	DNS          string    `json:"dns,omitempty"`
	Groups       []string  `json:"groups,omitempty"`
	Connected    bool      `json:"connected,omitempty"`
	LastSeen     time.Time `json:"last_seen,omitzero"`
	LoginExpired bool      `json:"login_expired,omitempty"`
	OS           string    `json:"os,omitempty"`
	Version      string    `json:"version,omitempty"`
	// PublicIP: where NetBird management sees the peer connect from, when that is a public address (its own,
	// or its site's NAT address)
	PublicIP   string `json:"public_ip,omitempty"`
	Missing    bool   `json:"missing,omitempty"` // overlay names a peer NetBird doesn't have
	Unplaced   bool   `json:"unplaced,omitempty"`
	AutoPlaced string `json:"auto_placed,omitempty"` // why a peer the overlay doesn't mention was put here
	Status     string `json:"status,omitempty"`      // e.g. "stopped" for a Proxmox guest
	Address    string `json:"address,omitempty"`     // LAN/public address of a non-peer box (what checks ping)
	Endpoint   string `json:"endpoint,omitempty"`    // host:port a service chip stands for (TCP check)
	NoMonitor  bool   `json:"no_monitor,omitempty"`  // overlay: monitor: false
	PublicName string `json:"public_name,omitempty"` // overlay public_name: DNS name it is reached by from outside
}

type Group struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type Resource struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	Address string   `json:"address"`
	Type    string   `json:"type"`
	Enabled bool     `json:"enabled"`
	Groups  []string `json:"groups"`
	Node    string   `json:"node"`
	Network string   `json:"network"`
	Note    string   `json:"note,omitempty"`
}

type Network struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	Description string     `json:"description,omitempty"`
	Routers     []string   `json:"routers"`
	Resources   []Resource `json:"resources"`
}

type Rule struct {
	Name     string   `json:"name"`
	Enabled  bool     `json:"enabled"`
	Action   string   `json:"action"`
	Src      []string `json:"src"`
	SrcPeers []string `json:"src_peers,omitempty"`
	Dst      []string `json:"dst"`
	DstPeers []string `json:"dst_peers,omitempty"`
	DstRes   []string `json:"dst_res,omitempty"`
	// DstEndpoints: destination (resource id or peer node id) -> boxes whose endpoints match the rule's ports,
	// e.g. "UDP 10000 to the Docker host" -> the jitsi chip. Empty when the rule has no ports.
	DstEndpoints  map[string][]string `json:"dst_endpoints,omitempty"`
	Proto         string              `json:"proto"`
	Ports         string              `json:"ports,omitempty"`
	Bidirectional bool                `json:"bidirectional"`
}

type Policy struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	Enabled     bool   `json:"enabled"`
	Rules       []Rule `json:"rules"`
}

type Route struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	Network string   `json:"network"`
	Enabled bool     `json:"enabled"`
	Peers   []string `json:"peers"`
	Dist    []string `json:"dist"`
	ACG     []string `json:"acg"`
	Exit    bool     `json:"exit"`
	Note    string   `json:"note,omitempty"`
}

type Target struct {
	Node    string   `json:"node,omitempty"`
	Res     string   `json:"res,omitempty"` // resource id, routes through its network
	Network string   `json:"network,omitempty"`
	Host    string   `json:"host,omitempty"`
	Port    int      `json:"port,omitempty"`
	Path    string   `json:"path,omitempty"`
	Proto   string   `json:"proto,omitempty"` // http | https (NetBird target protocol)
	Access  string   `json:"access,omitempty"`
	Direct  bool     `json:"direct,omitempty"`
	Enabled bool     `json:"enabled"`
	Then    []string `json:"then,omitempty"`
	Label   string   `json:"label,omitempty"`
	Next    string   `json:"next,omitempty"` // where a header-routed proxy at the target passes on to (detour)
}

type Service struct {
	ID       string   `json:"id"`
	Domain   string   `json:"domain"`
	Enabled  bool     `json:"enabled"`
	Status   string   `json:"status,omitempty"`
	Mode     string   `json:"mode,omitempty"`
	Private  bool     `json:"private"`
	Auth     string   `json:"auth"` // sso | none | mixed | other
	AuthText string   `json:"auth_text"`
	Groups   []string `json:"groups,omitempty"`
	Targets  []Target `json:"targets"`
	Cluster  string   `json:"cluster,omitempty"`   // proxy cluster serving it
	PassHost bool     `json:"pass_host,omitempty"` // the proxy sends the public Host header to the target
	// L4 services (mode tcp/udp/tls): the port the cluster's proxy instances listen on, and the sources allowed
	ListenPort   int      `json:"listen_port,omitempty"`
	AllowedCIDRs []string `json:"allowed_cidrs,omitempty"`
	Note         string   `json:"note,omitempty"`
	NoMonitor    bool     `json:"no_monitor,omitempty"` // overlay: monitor: false (no HTTPS check)
}

type Record struct {
	Name    string `json:"name"`
	Type    string `json:"type"`
	Content string `json:"content"`
	Node    string `json:"node,omitempty"`
}

type Zone struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	Domain  string   `json:"domain"`
	Enabled bool     `json:"enabled"`
	Dist    []string `json:"dist"`
	Records []Record `json:"records"`
}

type Flow struct {
	Name string      `json:"name"`
	Note string      `json:"note,omitempty"`
	Segs [][3]string `json:"segs"`
}

type Entry struct {
	Public    [][3]string `json:"public,omitempty"`
	MeshEntry string      `json:"mesh_entry,omitempty"`
	Proxy     string      `json:"proxy,omitempty"`
	Internet  string      `json:"internet,omitempty"`
}

type Finding struct {
	Level string `json:"level"` // warn | info
	Text  string `json:"text"`
	Tab   string `json:"tab,omitempty"`
	Ref   string `json:"ref,omitempty"`
}

// ---------------------------------------------------------------------------

type builder struct {
	s   *netbird.Snapshot
	o   *overlay.Overlay
	m   *Model
	ids map[string]bool

	nodes         map[string]*Node
	items         map[string]*layout.Item
	peerByID      map[string]*netbird.Peer
	peerByName    map[string]*netbird.Peer
	peerNode      map[string]string // NetBird peer id -> node id
	groupName     map[string]string // group id -> name
	groupPeers    map[string][]string
	resNode       map[string]string // resource id -> node id
	resByID       map[string]*Resource
	addrNode      map[string]string         // overlay address -> node id
	endpoint      map[string]string         // "host:port" / "host" -> node id
	ipNode        map[string]string         // peer mesh ip -> node id
	netPeers      map[string][]*layout.Item // network id -> auto-placed routing peers
	pve           []proxmox.Cluster
	explicitPeers map[string]bool // peers the overlay places by name
	chipBoxes     map[string]bool // boxes with chips: true
}

var slugRe = regexp.MustCompile(`[^a-z0-9]+`)

func (b *builder) uniqueID(want string) string {
	base := strings.Trim(slugRe.ReplaceAllString(strings.ToLower(want), "-"), "-")
	if base == "" {
		base = "n"
	}
	id := base
	for i := 2; b.ids[id]; i++ {
		id = base + "-" + strconv.Itoa(i)
	}
	b.ids[id] = true
	return id
}

func (b *builder) warn(level, text, tab, ref string) {
	b.m.Findings = append(b.m.Findings, Finding{Level: level, Text: text, Tab: tab, Ref: ref})
}

func normAddr(a string) string {
	a = strings.TrimSpace(a)
	if p, err := netip.ParsePrefix(a); err == nil && p.IsSingleIP() {
		return p.Addr().String()
	}
	return a
}

// Build merges snapshot and overlay. It never fails: problems become findings.
func Build(s *netbird.Snapshot, o *overlay.Overlay, pve []proxmox.Cluster) *Model {
	if o == nil {
		o = &overlay.Overlay{}
	}
	o = Expand(o, s, pve)
	b := &builder{s: s, o: o, m: &Model{}, ids: map[string]bool{},
		nodes: map[string]*Node{}, items: map[string]*layout.Item{},
		peerByID: map[string]*netbird.Peer{}, peerByName: map[string]*netbird.Peer{}, peerNode: map[string]string{},
		groupName: map[string]string{}, groupPeers: map[string][]string{}, resNode: map[string]string{},
		resByID: map[string]*Resource{}, addrNode: map[string]string{}, endpoint: map[string]string{}, ipNode: map[string]string{}, netPeers: map[string][]*layout.Item{},
		pve: pve, explicitPeers: map[string]bool{}, chipBoxes: map[string]bool{}}
	b.m.Meta.Title = o.Title
	if b.m.Meta.Title == "" {
		b.m.Meta.Title = "netmap"
	}
	b.m.Meta.FetchedAt = s.FetchedAt
	for _, miss := range s.Missing {
		b.warn("info", "Not read from NetBird: "+miss, "", "")
	}
	for i := range s.Peers {
		p := &s.Peers[i]
		b.peerByID[p.ID] = p
		b.peerByName[p.Name] = p
	}
	for _, g := range s.Groups {
		b.groupName[g.ID] = g.Name
		b.m.Groups = append(b.m.Groups, Group{ID: g.ID, Name: g.Name})
	}
	for _, p := range s.Peers {
		for _, g := range p.Groups {
			b.groupPeers[g.ID] = append(b.groupPeers[g.ID], p.ID)
		}
	}
	sort.Slice(b.m.Groups, func(i, j int) bool { return groupLess(b.m.Groups[i].Name, b.m.Groups[j].Name) })

	root := &layout.Item{ID: "_root", Dir: "column", Plain: true}
	if o.Map != nil {
		var reserve func(x *overlay.Box)
		reserve = func(x *overlay.Box) {
			if x.ID != "" {
				b.ids[x.ID] = true
			}
			if x.Peer != "" {
				b.explicitPeers[x.Peer] = true
			}
			for _, c := range x.Children {
				reserve(c)
			}
		}
		reserve(o.Map)
		for _, e := range o.Extend {
			for _, c := range e.Children {
				reserve(c)
			}
		}
		root.Children = append(root.Children, b.box(o.Map, ""))
	}
	b.resources()
	for ni := range b.m.Networks {
		for ri := range b.m.Networks[ni].Resources {
			r := &b.m.Networks[ni].Resources[ri]
			b.resByID[r.ID] = r
		}
	}
	b.chips()
	unplaced := &layout.Item{ID: "_unplaced", Dir: "row", Plain: true}
	b.unplacedPeers(unplaced)
	b.unplacedResources(unplaced)
	if len(unplaced.Children) > 0 {
		root.Children = append(root.Children, unplaced)
		b.m.Containers = append(b.m.Containers, Container{ID: "_unplaced", Kind: "plain"})
	}
	b.m.Meta.W, b.m.Meta.H = layout.Place(root, 20)
	for i := range b.m.Containers {
		c := &b.m.Containers[i]
		if it := b.items[c.ID]; it != nil {
			c.Rect = Rect{it.X, it.Y, it.W, it.H}
		}
	}
	for _, n := range b.m.Nodes {
		if it := b.items[n.ID]; it != nil {
			n.Rect = Rect{it.X, it.Y, it.W, it.H}
		}
	}
	b.policies()
	b.routes()
	b.services()
	b.zones()
	b.overlayLinks()
	b.l4Flows()
	b.m.normalize()
	return b.m
}

// normalize replaces nil slices with empty ones so the browser always gets arrays.
func (m *Model) normalize() {
	e := func(s *[]string) {
		if *s == nil {
			*s = []string{}
		}
	}
	if m.Containers == nil {
		m.Containers = []Container{}
	}
	if m.Nodes == nil {
		m.Nodes = []*Node{}
	}
	if m.Links == nil {
		m.Links = [][2]string{}
	}
	if m.Groups == nil {
		m.Groups = []Group{}
	}
	if m.Networks == nil {
		m.Networks = []Network{}
	}
	if m.Policies == nil {
		m.Policies = []Policy{}
	}
	if m.Routes == nil {
		m.Routes = []Route{}
	}
	if m.Services == nil {
		m.Services = []Service{}
	}
	if m.Zones == nil {
		m.Zones = []Zone{}
	}
	if m.Flows == nil {
		m.Flows = []Flow{}
	}
	if m.Findings == nil {
		m.Findings = []Finding{}
	}
	for _, n := range m.Nodes {
		e(&n.Groups)
	}
	for i := range m.Networks {
		e(&m.Networks[i].Routers)
		if m.Networks[i].Resources == nil {
			m.Networks[i].Resources = []Resource{}
		}
		for j := range m.Networks[i].Resources {
			e(&m.Networks[i].Resources[j].Groups)
		}
	}
	for i := range m.Policies {
		if m.Policies[i].Rules == nil {
			m.Policies[i].Rules = []Rule{}
		}
		for j := range m.Policies[i].Rules {
			r := &m.Policies[i].Rules[j]
			e(&r.Src)
			e(&r.Dst)
		}
	}
	for i := range m.Routes {
		e(&m.Routes[i].Peers)
		e(&m.Routes[i].Dist)
		e(&m.Routes[i].ACG)
	}
	for i := range m.Services {
		if m.Services[i].Targets == nil {
			m.Services[i].Targets = []Target{}
		}
	}
	for i := range m.Zones {
		e(&m.Zones[i].Dist)
		if m.Zones[i].Records == nil {
			m.Zones[i].Records = []Record{}
		}
	}
	for i := range m.Flows {
		if m.Flows[i].Segs == nil {
			m.Flows[i].Segs = [][3]string{}
		}
	}
}

func groupLess(a, b string) bool {
	if a == "All" {
		return b != "All"
	}
	if b == "All" {
		return false
	}
	return strings.ToLower(a) < strings.ToLower(b)
}

// box converts one overlay box (and its children) into containers/nodes + layout items.
func (b *builder) box(x *overlay.Box, parent string) *layout.Item {
	if x.Proxmox != "" {
		x = b.expandProxmox(x)
	}
	hasKids := len(x.Children) > 0
	// A box with children and a style (site/host/plain) stays a container even when it stands
	// for a resource (e.g. a hypervisor that is itself a NetBird resource).
	isNode := x.Peer != "" || x.Kind != "" || !hasKids ||
		(x.Style == "" && (len(x.Resources) > 0 || x.Address != "" || len(x.Endpoints) > 0))
	it := &layout.Item{Dir: x.Dir, NoGrow: x.Grow != nil && !*x.Grow, MinW: x.W, MinH: x.H, Gap: x.Gap}
	if it.Dir == "" {
		it.Dir = "column"
	}
	var id string
	if isNode {
		n := &Node{Kind: x.Kind, Label: x.Label, Sub: x.Sub, Note: x.Note, In: parent, Status: x.Status, NoMonitor: x.Monitor != nil && !*x.Monitor, PublicName: x.PublicName}
		if n.Kind == "" {
			n.Kind = "device"
		}
		if x.Peer != "" {
			if x.ID != "" {
				id = x.ID
			} else {
				id = b.uniqueID(x.Peer)
			}
			n.ID = id
			n.Kind = "peer"
			if p := b.peerByName[x.Peer]; p != nil {
				b.fillPeer(n, p)
				b.peerNode[p.ID] = id
				if x.Label != "" {
					n.Label = x.Label
				}
				if x.Sub != "" {
					n.Sub = x.Sub
				}
			} else {
				n.Label = x.Peer
				n.Missing = true
				b.warn("warn", fmt.Sprintf("Overlay places peer %q, but NetBird has no peer with that name", x.Peer), "", "")
			}
		} else {
			want := x.ID
			if want == "" {
				want = x.Label
			}
			if x.ID != "" {
				id = x.ID
			} else {
				id = b.uniqueID(want)
			}
		}
		if n.Label == "" {
			n.Label = id
		}
		n.ID = id
		if x.Address != "" && n.Sub == "" && n.Kind != "peer" {
			n.Sub = x.Address
		}
		if x.Address != "" {
			n.Address = normAddr(x.Address)
		}
		for _, e := range x.Endpoints {
			if h, p, err := net.SplitHostPort(strings.TrimSpace(e)); err == nil && h != "" && p != "" {
				n.Endpoint = net.JoinHostPort(h, p)
				break
			}
		}
		b.register(x, id)
		if x.ProxyCluster != "" {
			b.m.ProxyInstances = append(b.m.ProxyInstances, ProxyInstance{Cluster: x.ProxyCluster, Box: id, Label: n.Label, Address: firstNonEmpty(n.Address, n.IP)})
		}
		b.nodes[id] = n
		b.m.Nodes = append(b.m.Nodes, n)
		if hasKids {
			n.Layout = "top"
			it.Titled = true
			it.MinW = maxf(it.MinW, layout.TextWidth(n.Label, 13.5)+layout.TextWidth(n.Sub, 12)+40)
		} else {
			it.Leaf = true
			w, h := leafSize(n)
			it.MinW, it.MinH = maxf(it.MinW, w), maxf(it.MinH, h)
		}
	} else {
		kind := x.Style
		if kind == "" {
			if x.Label != "" {
				kind = "host"
			} else {
				kind = "plain"
			}
		}
		if x.ID != "" {
			id = x.ID
		} else if x.Label != "" {
			id = b.uniqueID(x.Label)
		} else {
			id = b.uniqueID("_box")
		}
		b.m.Containers = append(b.m.Containers, Container{ID: id, Kind: kind, Label: x.Label, Sub: x.Sub, Note: x.Note, In: parent, PublicName: x.PublicName, Location: x.Location})
		b.register(x, id)
		if x.ProxyCluster != "" {
			b.m.ProxyInstances = append(b.m.ProxyInstances, ProxyInstance{Cluster: x.ProxyCluster, Box: id, Label: firstNonEmpty(x.Label, id), Address: normAddr(x.Address)})
		}
		it.Plain = kind == "plain"
		it.Titled = kind != "plain" && x.Label != ""
		if it.Titled {
			it.MinW = maxf(it.MinW, layout.TextWidth(x.Label, 13.5)+layout.TextWidth(x.Sub, 12)+44)
		}
	}
	it.ID = id
	b.items[id] = it
	if x.Chips {
		b.chipBoxes[id] = true
	}
	for _, c := range x.Children {
		if c == nil || c.Hidden {
			continue
		}
		it.Children = append(it.Children, b.box(c, id))
	}
	return it
}

// register makes a box findable by address, resource name and service endpoint.
func (b *builder) register(x *overlay.Box, id string) {
	if x.Address != "" {
		b.addrNode[normAddr(x.Address)] = id
		b.endpoint[normAddr(x.Address)] = id
	}
	for _, r := range x.Resources {
		b.addrNode["res:"+r] = id
	}
	for _, e := range x.Endpoints {
		b.endpoint[strings.TrimSpace(e)] = id
	}
}

func maxf(a, b float64) float64 {
	if a > b {
		return a
	}
	return b
}

func leafSize(n *Node) (float64, float64) {
	switch n.Kind {
	case "service", "proxy":
		return maxf(54, layout.TextWidth(n.Label, 11.5)+18), 24
	}
	w := maxf(layout.TextWidth(n.Label, 13.5), layout.TextWidth(n.Sub, 12.5)) + 28
	h := 30.0
	if n.Sub != "" {
		h = 40
	}
	return maxf(w, 110), h
}

func (b *builder) fillPeer(n *Node, p *netbird.Peer) {
	n.PeerID, n.IP, n.DNS = p.ID, p.IP, p.DNSLabel
	n.Connected, n.LastSeen, n.LoginExpired = p.Connected, p.LastSeen, p.LoginExpired
	n.OS, n.Version = p.OS, p.Version
	if a, err := netip.ParseAddr(p.ConnectionIP); err == nil && a.IsGlobalUnicast() && !a.IsPrivate() && !netip.MustParsePrefix("100.64.0.0/10").Contains(a) {
		n.PublicIP = a.String()
	}
	if n.Label == "" {
		n.Label = p.Name
	}
	if n.Sub == "" {
		n.Sub = p.IP
	}
	for _, g := range p.Groups {
		n.Groups = append(n.Groups, g.Name)
	}
	sort.Slice(n.Groups, func(i, j int) bool { return groupLess(n.Groups[i], n.Groups[j]) })
	if p.IP != "" {
		b.ipNode[p.IP] = n.ID
	}
}

// siteOf returns the nearest enclosing site container of a box (or its top-level container).
func (b *builder) siteOf(id string) string {
	kinds := map[string]string{}
	parents := map[string]string{}
	for _, c := range b.m.Containers {
		kinds[c.ID], parents[c.ID] = c.Kind, c.In
	}
	last := ""
	for p, n := id, 0; p != "" && n < 50; n++ {
		if k, ok := kinds[p]; ok {
			if k == "site" {
				return p
			}
			if k != "plain" {
				last = p
			}
			p = parents[p]
			continue
		}
		if nd := b.nodes[p]; nd != nil {
			p = nd.In
			continue
		}
		break
	}
	return last
}

// placeByRule decides where a peer the overlay doesn't mention belongs:
//  1. a routing peer goes to the site that holds its network's resources (or to the network's
//     auto box when those aren't placed either);
//  2. otherwise a peer whose local interface address lies in a placed subnet resource goes to
//     that subnet's site (most specific subnet wins).
//
// It returns the site container id, or the network id (net=true), and a reason.
func (b *builder) placeByRule(p *netbird.Peer) (target string, net bool, reason string) {
	for _, n := range b.s.Networks {
		isRouter := false
		for _, r := range n.RouterList {
			if !r.Enabled {
				continue
			}
			if r.Peer == p.ID {
				isRouter = true
			}
			for _, g := range r.PeerGroups {
				for _, pg := range p.Groups {
					if pg.ID == g {
						isRouter = true
					}
				}
			}
		}
		if !isRouter {
			continue
		}
		count := map[string]int{}
		best := ""
		for _, mn := range b.m.Networks {
			if mn.ID != n.ID {
				continue
			}
			for _, r := range mn.Resources {
				if r.Node == "" {
					continue
				}
				if s := b.siteOf(r.Node); s != "" {
					count[s]++
					if best == "" || count[s] > count[best] {
						best = s
					}
				}
			}
		}
		if best != "" {
			return best, false, "routing peer of " + n.Name
		}
		return n.ID, true, "routing peer of " + n.Name
	}
	bestBits := -1
	for _, a := range p.NetworkAddresses {
		ip, err := netip.ParsePrefix(a.NetIP)
		if err != nil {
			continue
		}
		for _, mn := range b.m.Networks {
			for _, r := range mn.Resources {
				if r.Type != "subnet" {
					continue
				}
				pre, err := netip.ParsePrefix(r.Address)
				if err != nil || !pre.Contains(ip.Addr()) || pre.Bits() <= bestBits {
					continue
				}
				why := fmt.Sprintf("its address %s is in %s (%s)", ip.Addr(), r.Name, r.Address)
				_, isNode := b.nodes[r.Node]
				if r.Node == "" { // subnet not on the map either: join the network's auto box
					target, net, bestBits, reason = mn.ID, true, pre.Bits(), why
				} else if b.items[r.Node] != nil && !isNode { // the subnet is an area (container): go inside
					target, net, bestBits, reason = r.Node, false, pre.Bits(), why
				} else if s := b.siteOf(r.Node); s != "" {
					target, net, bestBits, reason = s, false, pre.Bits(), why
				}
			}
		}
	}
	return target, net, reason
}

func (b *builder) unplacedPeers(into *layout.Item) {
	var list []*netbird.Peer
	for i := range b.s.Peers {
		p := &b.s.Peers[i]
		if _, ok := b.peerNode[p.ID]; !ok {
			list = append(list, p)
		}
	}
	if len(list) == 0 {
		return
	}
	sort.Slice(list, func(i, j int) bool { return strings.ToLower(list[i].Name) < strings.ToLower(list[j].Name) })
	var leaves []*layout.Item
	cid := ""
	for _, p := range list {
		target, toNet, reason := b.placeByRule(p)
		id := b.uniqueID(p.Name)
		n := &Node{ID: id, Kind: "peer"}
		b.fillPeer(n, p)
		n.ID = id
		b.ipNode[p.IP] = id
		b.peerNode[p.ID] = id
		b.nodes[id] = n
		b.m.Nodes = append(b.m.Nodes, n)
		w, h := leafSize(n)
		it := &layout.Item{ID: id, Leaf: true, MinW: w, MinH: h}
		b.items[id] = it
		switch {
		case target != "" && !toNet:
			n.In, n.AutoPlaced = target, reason
			b.items[target].Children = append(b.items[target].Children, it)
			b.warn("info", fmt.Sprintf("Peer %s placed automatically in %s: %s", p.Name, b.containerLabel(target), reason), "peers", id)
		case toNet:
			n.AutoPlaced = reason
			b.netPeers[target] = append(b.netPeers[target], it)
			b.warn("info", fmt.Sprintf("Peer %s placed automatically with %s", p.Name, reason), "peers", id)
		default:
			if cid == "" {
				cid = b.uniqueID("unplaced-peers")
			}
			n.In, n.Unplaced = cid, true
			leaves = append(leaves, it)
			b.warn("info", fmt.Sprintf("Peer %s isn't placed in the overlay", p.Name), "peers", id)
		}
	}
	if len(leaves) > 0 {
		b.m.Containers = append(b.m.Containers, Container{ID: cid, Kind: "site", Label: "Unplaced peers", Sub: strconv.Itoa(len(leaves)), In: "_unplaced"})
		b.addColumns(into, cid, leaves)
	}
}

func (b *builder) containerLabel(id string) string {
	for _, c := range b.m.Containers {
		if c.ID == id && c.Label != "" {
			return c.Label
		}
	}
	return id
}

// addColumns puts leaves into a titled container as columns of at most 6.
func (b *builder) addColumns(into *layout.Item, cid string, leaves []*layout.Item) {
	c := &layout.Item{ID: cid, Dir: "row", Titled: true, MinW: 200, NoGrow: true}
	b.items[cid] = c
	for i := 0; i < len(leaves); i += 6 {
		end := min(i+6, len(leaves))
		colID := b.uniqueID("_col")
		b.m.Containers = append(b.m.Containers, Container{ID: colID, Kind: "plain", In: cid})
		for _, l := range leaves[i:end] {
			if n := b.nodes[l.ID]; n != nil {
				n.In = colID
			}
		}
		col := &layout.Item{ID: colID, Dir: "column", Plain: true, NoGrow: true, Children: leaves[i:end]}
		b.items[colID] = col
		c.Children = append(c.Children, col)
	}
	into.Children = append(into.Children, c)
}

func (b *builder) resources() {
	for _, net := range b.s.Networks {
		mn := Network{ID: net.ID, Name: net.Name, Description: net.Description}
		for _, r := range net.RouterList {
			if !r.Enabled {
				continue
			}
			if r.Peer != "" {
				mn.Routers = appendUnique(mn.Routers, r.Peer)
			}
			for _, g := range r.PeerGroups {
				for _, p := range b.groupPeers[g] {
					mn.Routers = appendUnique(mn.Routers, p)
				}
			}
		}
		for _, r := range net.ResourceList {
			res := Resource{ID: r.ID, Name: r.Name, Address: r.Address, Type: r.Type, Enabled: r.Enabled, Network: net.ID, Note: r.Description}
			for _, g := range r.Groups {
				res.Groups = append(res.Groups, g.Name)
			}
			if id, ok := b.addrNode["res:"+r.Name]; ok {
				res.Node = id
			} else if id, ok := b.addrNode["res:"+r.Address]; ok {
				res.Node = id
			} else if id, ok := b.addrNode[normAddr(r.Address)]; ok {
				res.Node = id
			}
			mn.Resources = append(mn.Resources, res)
		}
		b.m.Networks = append(b.m.Networks, mn)
	}
}

func (b *builder) unplacedResources(into *layout.Item) {
	for ni := range b.m.Networks {
		net := &b.m.Networks[ni]
		// routing peers that belong to this network but whose resources aren't placed either
		peers := b.netPeers[net.ID]
		leaves := append([]*layout.Item{}, peers...)
		cid := ""
		if len(peers) > 0 {
			cid = b.uniqueID("auto-" + net.Name)
			for _, it := range peers {
				b.nodes[it.ID].In = cid
			}
		}
		unplacedRes := 0
		for ri := range net.Resources {
			r := &net.Resources[ri]
			if r.Node != "" {
				continue
			}
			unplacedRes++
			if cid == "" {
				cid = b.uniqueID("auto-" + net.Name)
			}
			kind := "device"
			if r.Type == "subnet" {
				kind = "subnet"
			}
			id := b.uniqueID(r.Name)
			n := &Node{ID: id, Kind: kind, Label: r.Name, Sub: r.Address, In: cid, Unplaced: true}
			if r.Type == "host" {
				n.Address = normAddr(r.Address)
			}
			b.nodes[id] = n
			b.m.Nodes = append(b.m.Nodes, n)
			r.Node = id
			b.addrNode[normAddr(r.Address)] = id
			w, h := leafSize(n)
			it := &layout.Item{ID: id, Leaf: true, MinW: w, MinH: h}
			b.items[id] = it
			leaves = append(leaves, it)
		}
		if cid != "" {
			b.m.Containers = append(b.m.Containers, Container{ID: cid, Kind: "site", Label: net.Name + " (auto)", Sub: strconv.Itoa(len(leaves)), In: "_unplaced",
				Note: "Network " + net.Name + ": routing peers and resources the overlay doesn't place"})
			b.addColumns(into, cid, leaves)
			if unplacedRes > 0 {
				b.warn("info", fmt.Sprintf("%d resources of %s aren't placed in the overlay", unplacedRes, net.Name), "networks", net.ID)
			}
		}
	}
	// routers: peer ids -> node ids
	for ni := range b.m.Networks {
		net := &b.m.Networks[ni]
		for i, p := range net.Routers {
			net.Routers[i] = b.peerNode[p]
		}
		for ri := range net.Resources {
			r := net.Resources[ri]
			b.resByID[r.ID] = &net.Resources[ri]
			b.resNode[r.ID] = r.Node
		}
		if len(net.Routers) == 0 {
			b.warn("info", fmt.Sprintf("Network %s has no enabled routing peer", net.Name), "networks", net.ID)
		}
	}
}

func appendUnique(s []string, v string) []string {
	for _, x := range s {
		if x == v {
			return s
		}
	}
	return append(s, v)
}

func (b *builder) names(ids []string) []string {
	var out []string
	for _, id := range ids {
		if n, ok := b.groupName[id]; ok {
			out = append(out, n)
		} else {
			out = append(out, id)
		}
	}
	return out
}

func refNames(refs []netbird.GroupRef) []string {
	var out []string
	for _, r := range refs {
		out = append(out, r.Name)
	}
	return out
}

func (b *builder) policies() {
	for _, p := range b.s.Policies {
		mp := Policy{ID: p.ID, Name: p.Name, Description: p.Description, Enabled: p.Enabled}
		for _, r := range p.Rules {
			mr := Rule{Name: r.Name, Enabled: r.Enabled, Action: r.Action, Proto: r.Protocol, Bidirectional: r.Bidirectional,
				Src: refNames(r.Sources), Dst: refNames(r.Destinations)}
			var ports []string
			ports = append(ports, r.Ports...)
			for _, pr := range r.PortRanges {
				if pr.Start == pr.End {
					ports = append(ports, strconv.Itoa(pr.Start))
				} else {
					ports = append(ports, fmt.Sprintf("%d-%d", pr.Start, pr.End))
				}
			}
			mr.Ports = strings.Join(ports, ", ")
			if sr := r.SourceResource; sr != nil && sr.Type == "peer" {
				if n := b.peerNode[sr.ID]; n != "" {
					mr.SrcPeers = append(mr.SrcPeers, n)
				}
			}
			if dr := r.DestinationResource; dr != nil {
				if dr.Type == "peer" {
					if n := b.peerNode[dr.ID]; n != "" {
						mr.DstPeers = append(mr.DstPeers, n)
					}
				} else if _, ok := b.resByID[dr.ID]; ok {
					mr.DstRes = append(mr.DstRes, dr.ID)
				}
			}
			mr.DstEndpoints = b.ruleEndpoints(r, mr)
			mp.Rules = append(mp.Rules, mr)
		}
		b.m.Policies = append(b.m.Policies, mp)
	}
	sort.SliceStable(b.m.Policies, func(i, j int) bool {
		if b.m.Policies[i].Enabled != b.m.Policies[j].Enabled {
			return b.m.Policies[i].Enabled
		}
		return strings.ToLower(b.m.Policies[i].Name) < strings.ToLower(b.m.Policies[j].Name)
	})
}

// portMatcher reports whether a port is covered by a rule's ports and port ranges.
func portMatcher(r netbird.PolicyRule) func(int) bool {
	var single []int
	for _, p := range r.Ports {
		if lo, hi, ok := strings.Cut(p, "-"); ok {
			a, _ := strconv.Atoi(lo)
			z, _ := strconv.Atoi(hi)
			r.PortRanges = append(r.PortRanges, netbird.PortRange{Start: a, End: z})
		} else if n, err := strconv.Atoi(p); err == nil {
			single = append(single, n)
		}
	}
	ranges := r.PortRanges
	return func(port int) bool {
		for _, n := range single {
			if n == port {
				return true
			}
		}
		for _, pr := range ranges {
			if port >= pr.Start && port <= pr.End {
				return true
			}
		}
		return false
	}
}

// ruleEndpoints maps each destination of a rule with ports to the boxes whose endpoints
// ("host:port" in the overlay) the rule opens.
func (b *builder) ruleEndpoints(r netbird.PolicyRule, mr Rule) map[string][]string {
	if len(r.Ports) == 0 && len(r.PortRanges) == 0 {
		return nil
	}
	type ep struct {
		addr netip.Addr
		port int
		node string
	}
	var eps []ep
	for k, node := range b.endpoint {
		host, port, ok := strings.Cut(k, ":")
		if !ok {
			continue
		}
		a, err := netip.ParseAddr(host)
		n, err2 := strconv.Atoi(port)
		if err == nil && err2 == nil {
			eps = append(eps, ep{a, n, node})
		}
	}
	if len(eps) == 0 {
		return nil
	}
	match := portMatcher(r)
	out := map[string][]string{}
	add := func(key string, pre netip.Prefix) {
		for _, e := range eps {
			if pre.Contains(e.addr) && match(e.port) {
				out[key] = appendUnique(out[key], e.node)
			}
		}
	}
	resPrefix := func(res *Resource) (netip.Prefix, bool) {
		if p, err := netip.ParsePrefix(res.Address); err == nil {
			return p, true
		}
		if a, err := netip.ParseAddr(res.Address); err == nil {
			return netip.PrefixFrom(a, a.BitLen()), true
		}
		return netip.Prefix{}, false
	}
	for _, g := range mr.Dst {
		for _, mn := range b.m.Networks {
			for i := range mn.Resources {
				res := &mn.Resources[i]
				for _, rg := range res.Groups {
					if rg == g {
						if p, ok := resPrefix(res); ok {
							add(res.ID, p)
						}
					}
				}
			}
		}
		for _, p := range b.s.Peers {
			for _, pg := range p.Groups {
				if pg.Name == g || g == "All" {
					if a, err := netip.ParseAddr(p.IP); err == nil {
						add(b.peerNode[p.ID], netip.PrefixFrom(a, a.BitLen()))
					}
					break
				}
			}
		}
	}
	for _, id := range mr.DstRes {
		if res := b.resByID[id]; res != nil {
			if p, ok := resPrefix(res); ok {
				add(id, p)
			}
		}
	}
	for _, n := range mr.DstPeers {
		if nd := b.nodes[n]; nd != nil {
			if a, err := netip.ParseAddr(nd.IP); err == nil {
				add(n, netip.PrefixFrom(a, a.BitLen()))
			}
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func (b *builder) routes() {
	for _, r := range b.s.Routes {
		mr := Route{ID: r.ID, Name: r.Description, Network: r.Network, Enabled: r.Enabled,
			Dist: b.names(r.Groups), ACG: b.names(r.AccessControlGroups), Note: r.NetworkID}
		if mr.Name == "" {
			mr.Name = r.NetworkID
		}
		if mr.Network == "" && len(r.Domains) > 0 {
			mr.Network = strings.Join(r.Domains, ", ")
		}
		mr.Exit = r.Network == "0.0.0.0/0" || r.Network == "::/0"
		if r.Peer != "" {
			if n := b.peerNode[r.Peer]; n != "" {
				mr.Peers = append(mr.Peers, n)
			}
		}
		for _, g := range r.PeerGroups {
			for _, p := range b.groupPeers[g] {
				if n := b.peerNode[p]; n != "" {
					mr.Peers = appendUnique(mr.Peers, n)
				}
			}
		}
		if r.Enabled && len(r.AccessControlGroups) == 0 {
			b.warn("warn", fmt.Sprintf("Route %q has no access-control group: NetBird allows all traffic through its routing peer", mr.Name), "routes", r.ID)
		}
		b.m.Routes = append(b.m.Routes, mr)
	}
}

func isPrivate(host string) bool {
	a, err := netip.ParseAddr(host)
	return err == nil && (a.IsPrivate() || a.IsLoopback())
}

func (b *builder) services() {
	ov := b.o.Services
	if b.o.Internet != "" {
		if b.known(b.o.Internet) {
			b.m.Entry.Internet = b.o.Internet
		} else {
			b.warn("warn", fmt.Sprintf("internet %q isn't a box on the map", b.o.Internet), "", "")
		}
	}
	for _, h := range ov.Entry {
		if seg, ok := b.seg(h, "services.entry"); ok {
			b.m.Entry.Public = append(b.m.Entry.Public, seg)
		}
	}
	if ov.MeshEntry != "" {
		if b.known(ov.MeshEntry) {
			b.m.Entry.MeshEntry = ov.MeshEntry
		} else {
			b.warn("warn", fmt.Sprintf("services.mesh_entry %q isn't a box on the map", ov.MeshEntry), "", "")
		}
	}
	if ov.Proxy != "" {
		if b.known(ov.Proxy) {
			b.m.Entry.Proxy = ov.Proxy
		} else {
			b.warn("warn", fmt.Sprintf("services.proxy %q isn't a box on the map", ov.Proxy), "", "")
		}
	}
	for _, s := range b.s.Services {
		ms := Service{ID: s.ID, Domain: s.Domain, Enabled: s.Enabled, Status: s.Meta.Status, Mode: s.Mode, Private: s.Private, Cluster: s.Cluster, PassHost: s.PassHostHeader,
			ListenPort: s.ListenPort, AllowedCIDRs: s.AccessRestrictions.AllowedCIDRs}
		if h, ok := ov.Hints[s.Domain]; ok && h.Monitor != nil && !*h.Monitor {
			ms.NoMonitor = true
		}
		var auth []string
		if a := s.Auth.Bearer; a != nil && a.Enabled {
			ms.Groups = b.names(a.DistributionGroups)
			auth = append(auth, "NetBird SSO")
		}
		if a := s.Auth.Password; a != nil && a.Enabled {
			auth = append(auth, "password")
		}
		if a := s.Auth.PIN; a != nil && a.Enabled {
			auth = append(auth, "PIN")
		}
		if a := s.Auth.Link; a != nil && a.Enabled {
			auth = append(auth, "link")
		}
		for _, h := range s.Auth.Headers {
			if h.Enabled {
				auth = append(auth, "header "+h.Header)
			}
		}
		var pathRules []string
		for _, t := range s.Targets {
			mt := Target{Host: t.Host, Port: t.Port, Path: t.Path, Proto: t.Protocol, Access: t.AccessAction, Direct: t.Options.DirectUpstream, Enabled: t.Enabled, Next: string(t.Options.CustomHeaders)}
			if t.AccessAction != "" && t.AccessAction != "inherit" {
				p := t.Path
				if p == "" {
					p = "/"
				}
				pathRules = append(pathRules, p+" "+t.AccessAction)
			}
			port := t.Port
			if port == 0 { // NetBird: 0 = the protocol's default port
				switch t.Protocol {
				case "https":
					port = 443
				case "http":
					port = 80
				}
				mt.Port = port
			}
			// Most specific first: host:port endpoint, host, then the NetBird target itself.
			if n, ok := b.endpoint[t.Host+":"+strconv.Itoa(port)]; ok && t.Host != "" {
				mt.Node = n
			} else if n, ok := b.endpoint[t.Host]; ok && t.Host != "" {
				mt.Node = n
			}
			switch {
			case t.TargetType == "peer":
				if mt.Node == "" {
					mt.Node = b.peerNode[t.TargetID]
				}
			case b.resByID[t.TargetID] != nil:
				r := b.resByID[t.TargetID]
				mt.Res, mt.Network = r.ID, r.Network
				if mt.Node == "" {
					mt.Node = r.Node
				}
				mt.Label = r.Name
			}
			if mt.Direct {
				mt.Res, mt.Network = "", ""
			}
			if mt.Node == "" && t.Host != "" {
				mt.Label = t.Host
			}
			if h, ok := ov.Hints[s.Domain]; ok {
				// a target that is itself one of the next hops is reached without the balancer in front of them
				if mt.Node != "" && !slices.Contains(h.Then, mt.Node) {
					for _, x := range h.Then {
						if b.known(x) {
							mt.Then = append(mt.Then, x)
						}
					}
				}
				ms.Note = h.Note
			}
			ms.Targets = append(ms.Targets, mt)
		}
		switch {
		case s.Private:
			// NetBird only: reachable from peers of the access groups through the proxy's mesh address; from
			// outside (and from monitors on the public path) the proxy answers 404 without asking the target
			ms.Groups = b.names(s.AccessGroups)
			ms.Auth, ms.AuthText = "private", "NetBird only"
			if len(auth) > 0 {
				ms.AuthText += ", " + strings.Join(auth, ", ")
			}
		case len(auth) == 0 && len(pathRules) == 0:
			ms.Auth, ms.AuthText = "none", "No NetBird auth"
		case len(pathRules) > 0:
			ms.Auth = "mixed"
			ms.AuthText = strings.Join(append(auth, pathRules...), "; ")
		case len(auth) == 1 && auth[0] == "NetBird SSO":
			ms.Auth, ms.AuthText = "sso", "NetBird SSO"
		default:
			ms.Auth, ms.AuthText = "other", strings.Join(auth, ", ")
		}
		if s.Enabled && s.Meta.Status != "" && s.Meta.Status != "active" {
			b.warn("warn", fmt.Sprintf("Service %s is %s", s.Domain, s.Meta.Status), "services", s.ID)
		}
		b.m.Services = append(b.m.Services, ms)
	}
	sort.SliceStable(b.m.Services, func(i, j int) bool { return domainLess(b.m.Services[i].Domain, b.m.Services[j].Domain) })
	b.proxyInstances()
}

// IsL4 says whether a service is a plain port relay (mode tcp/udp/tls) rather than HTTP.
func IsL4(mode string) bool { return mode == "tcp" || mode == "udp" || mode == "tls" }

// proxyInstances reports proxy_cluster boxes that can't be used and L4 services whose cluster has none.
func (b *builder) proxyInstances() {
	used := map[string]bool{}
	for _, s := range b.m.Services {
		used[s.Cluster] = true
	}
	have := map[string]bool{}
	for _, p := range b.m.ProxyInstances {
		have[p.Cluster] = true
		if p.Address == "" {
			b.warn("warn", fmt.Sprintf("%s runs proxy cluster %s, but has no address – its L4 ports can't be checked (give it address:)", p.Label, p.Cluster), "", p.Box)
		}
		if !used[p.Cluster] {
			b.warn("info", fmt.Sprintf("%s: no NetBird service uses proxy cluster %s (proxy_cluster)", p.Label, p.Cluster), "", p.Box)
		}
	}
	missing := map[string]string{}
	for _, s := range b.m.Services {
		if s.Enabled && IsL4(s.Mode) && !have[s.Cluster] && missing[s.Cluster] == "" {
			missing[s.Cluster] = s.ID
		}
	}
	for _, cl := range slices.Sorted(maps.Keys(missing)) {
		b.warn("info", fmt.Sprintf("Proxy cluster %s has L4 services, but no box is marked proxy_cluster: %s – netmap can't check their ports", cl, cl), "services", missing[cl])
	}
}

// domainLess sorts by registrable part first (example.com before its subdomains, grouped).
func domainLess(a, b string) bool {
	ra, rb := reverseLabels(a), reverseLabels(b)
	return ra < rb
}

func reverseLabels(d string) string {
	p := strings.Split(d, ".")
	for i, j := 0, len(p)-1; i < j; i, j = i+1, j-1 {
		p[i], p[j] = p[j], p[i]
	}
	return strings.Join(p, ".")
}

func (b *builder) zones() {
	// all A/CNAME records across zones, for resolving CNAME chains
	type rec struct{ t, c string }
	all := map[string][]rec{}
	for _, z := range b.s.Zones {
		for _, r := range z.Records {
			n := strings.TrimSuffix(strings.ToLower(r.Name), ".")
			all[n] = append(all[n], rec{r.Type, strings.TrimSuffix(strings.ToLower(r.Content), ".")})
		}
	}
	var resolve func(name string, depth int) string
	resolve = func(name string, depth int) string {
		if depth > 6 {
			return ""
		}
		for _, r := range all[name] {
			switch r.t {
			case "A", "AAAA":
				if n := b.nodeForIP(r.c); n != "" {
					return n
				}
			case "CNAME":
				if n := resolve(r.c, depth+1); n != "" {
					return n
				}
			}
		}
		return ""
	}
	for _, z := range b.s.Zones {
		mz := Zone{ID: z.ID, Name: z.Name, Domain: z.Domain, Enabled: z.Enabled, Dist: b.names(z.DistributionGroups)}
		for _, r := range z.Records {
			mr := Record{Name: r.Name, Type: r.Type, Content: r.Content}
			switch r.Type {
			case "A", "AAAA":
				mr.Node = b.nodeForIP(r.Content)
			case "CNAME":
				mr.Node = resolve(strings.TrimSuffix(strings.ToLower(r.Content), "."), 0)
			}
			mz.Records = append(mz.Records, mr)
		}
		b.m.Zones = append(b.m.Zones, mz)
	}
}

func (b *builder) nodeForIP(ip string) string {
	if n, ok := b.ipNode[ip]; ok {
		return n
	}
	if n, ok := b.endpoint[ip]; ok {
		return n
	}
	if n, ok := b.addrNode[ip]; ok {
		return n
	}
	return ""
}

func (b *builder) known(id string) bool {
	if _, ok := b.nodes[id]; ok {
		return true
	}
	_, ok := b.items[id]
	return ok
}

func (b *builder) seg(h []string, where string) ([3]string, bool) {
	style := "mesh"
	if len(h) == 3 {
		style = h[2]
	}
	for _, id := range h[:2] {
		if !b.known(id) {
			b.warn("warn", fmt.Sprintf("%s: %q isn't a box on the map", where, id), "", "")
			return [3]string{}, false
		}
	}
	return [3]string{h[0], h[1], style}, true
}

// l4Flows draws the traffic of L4 proxy services (mode tcp/udp/tls), which has no other place on the map: the
// clients reach a proxy instance of the service's cluster on its LAN address (lan), the instance relays to the
// target through the mesh (mesh). One flow per cluster and target host; its ports are in the name. The clients
// are the boxes of the overlay hint used_by, else the networks the allowed source ranges stand for (the subnet
// resource with that range, or the narrowest one holding it).
func (b *builder) l4Flows() {
	type group struct {
		cluster, host string
		ports         []string
		domains       []string
		segs          [][3]string
	}
	var order []string
	groups := map[string]*group{}
	add := func(g *group, s [3]string) {
		if s[0] == "" || s[1] == "" || s[0] == s[1] || slices.Contains(g.segs, s) {
			return
		}
		g.segs = append(g.segs, s)
	}
	for _, s := range b.m.Services {
		if !s.Enabled || !IsL4(s.Mode) {
			continue
		}
		var insts []ProxyInstance
		for _, p := range b.m.ProxyInstances {
			if p.Cluster == s.Cluster {
				insts = append(insts, p)
			}
		}
		if len(insts) == 0 {
			continue // reported by proxyInstances
		}
		var sources []string
		if h, ok := b.o.Services.Hints[s.Domain]; ok && len(h.UsedBy) > 0 {
			for _, u := range h.UsedBy {
				if b.known(u) {
					sources = append(sources, u)
				} else {
					b.warn("warn", fmt.Sprintf("service_hints %s: used_by %q isn't a box on the map", s.Domain, u), "services", s.ID)
				}
			}
		} else {
			for _, c := range s.AllowedCIDRs {
				if n := b.subnetBox(c); n != "" {
					sources = append(sources, n)
				}
			}
		}
		for _, t := range s.Targets {
			if !t.Enabled || t.Node == "" {
				continue
			}
			k := s.Cluster + "\x00" + t.Host
			g := groups[k]
			if g == nil {
				g = &group{cluster: s.Cluster, host: b.hostLabel(t.Node)}
				groups[k] = g
				order = append(order, k)
			}
			port := strconv.Itoa(s.ListenPort)
			if s.Mode == "udp" {
				port += "/udp"
			}
			if !slices.Contains(g.ports, port) {
				g.ports = append(g.ports, port)
			}
			g.domains = append(g.domains, s.Domain)
			for _, in := range insts {
				for _, src := range sources {
					add(g, [3]string{src, in.Box, "lan"})
				}
				add(g, [3]string{in.Box, t.Node, "mesh"})
			}
		}
	}
	for _, k := range order {
		g := groups[k]
		b.m.Flows = append(b.m.Flows, Flow{Name: g.cluster + " :" + strings.Join(g.ports, ", :") + " → " + g.host,
			Note: "NetBird L4 proxy services (derived): " + strings.Join(g.domains, ", "), Segs: g.segs})
	}
}

// subnetBox returns the box of the subnet resource for a range: the resource with exactly that range, else the
// narrowest one holding it.
func (b *builder) subnetBox(cidr string) string {
	want, err := netip.ParsePrefix(strings.TrimSpace(cidr))
	if err != nil {
		return ""
	}
	want = want.Masked()
	best, bits := "", -1
	for _, nw := range b.m.Networks {
		for _, r := range nw.Resources {
			if !r.Enabled || r.Node == "" || !b.known(r.Node) {
				continue
			}
			p, err := netip.ParsePrefix(r.Address)
			if err != nil {
				continue
			}
			p = p.Masked()
			if p == want {
				return r.Node
			}
			if p.Bits() <= want.Bits() && p.Contains(want.Addr()) && p.Bits() > bits {
				best, bits = r.Node, p.Bits()
			}
		}
	}
	return best
}

// hostLabel names the host a box stands for: a port chip's host, else the box itself.
func (b *builder) hostLabel(id string) string {
	n := b.nodes[id]
	if n == nil {
		return id
	}
	if n.Kind != "service" {
		return n.Label
	}
	// up through layout boxes to the host node
	in := n.In
	for seen := 0; in != "" && seen < 16; seen++ {
		if h := b.nodes[in]; h != nil {
			return h.Label
		}
		next := ""
		for _, c := range b.m.Containers {
			if c.ID == in {
				next = c.In
				break
			}
		}
		in = next
	}
	return n.Label
}

func (b *builder) overlayLinks() {
	for _, l := range b.o.Links {
		if b.known(l[0]) && b.known(l[1]) {
			b.m.Links = append(b.m.Links, [2]string{l[0], l[1]})
		} else {
			b.warn("warn", fmt.Sprintf("links: %v names a box that isn't on the map", l), "", "")
		}
	}
	for _, f := range b.o.Flows {
		mf := Flow{Name: f.Name, Note: f.Note}
		for _, h := range f.Hops {
			if s, ok := b.seg(h, "flow "+f.Name); ok {
				mf.Segs = append(mf.Segs, s)
			}
		}
		b.m.Flows = append(b.m.Flows, mf)
	}
}
