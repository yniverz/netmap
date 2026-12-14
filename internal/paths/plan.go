package paths

import (
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"github.com/yniverz/netmap/internal/checks"
)

// Task kinds (what a check is for).
const (
	KAnchor  = "anchor"  // internet reference host
	KPublic  = "public"  // another site's public address
	KMesh    = "mesh"    // another probe over NetBird
	KPartner = "partner" // the other probe of the same site, over the LAN
	KGateway = "gateway" // another site's gateway, over NetBird
	KRouted  = "routed"  // a LAN host of another site, through its gateways
	KLocal   = "local"   // a host in the probe's own site
	KBackend = "backend" // a service backend port, from inside its site
	KService = "service" // a service end to end through the public entry
	KL4      = "l4"      // an L4 proxy port of an instance in the probe's site
	KExtra   = "extra"   // overlay extra check
	KDNS     = "dns"     // a site's public_name points at its address
	KISP     = "isp"     // the first router of the site's internet provider
	KEntry   = "entry"   // the HTTPS port of a host on the public way in, from its own site
	KReport  = "report"  // a probe reaching the core (judged from its silence)
)

// Probe is one registered probe.
type Probe struct {
	Name    string   `json:"name"`
	Site    string   `json:"site"`
	MeshIP  string   `json:"mesh_ip,omitempty"`
	LANIPs  []string `json:"lan_ips,omitempty"`
	Host    string   `json:"host,omitempty"` // the box it runs on, when known
	Core    bool     `json:"core,omitempty"`
	Version string   `json:"version,omitempty"`
}

// Task is one check run by one probe, with the path it measures.
type Task struct {
	checks.Spec
	Probe   string   `json:"probe"`
	Kind    string   `json:"kind"`
	Name    string   `json:"name"`
	Path    []string `json:"path"`
	From    string   `json:"from"`              // source site
	To      string   `json:"to,omitempty"`      // target site ("" = internet)
	Subject string   `json:"subject,omitempty"` // host id, domain or anchor this is about
	// OpenAfter: minutes a failure of this check alone must last before it becomes a problem (0 = default)
	OpenAfter int `json:"open_after,omitempty"`
	// NoLoss: the target is a router answering pings to itself – routers drop such echoes under load, so loss here
	// says nothing about the path (outages and latency still count)
	NoLoss bool `json:"no_loss,omitempty"`
	Trace  bool `json:"trace,omitempty"` // a traceroute (route history, not judged)
	// Service: the domain a backend check is for
	Service string `json:"service,omitempty"`
}

// Key is how results are stored: check + probe.
func (t *Task) Key() string { return t.ID + "|" + t.Probe }

func pair(kind, a, b string) string {
	if b < a {
		a, b = b, a
	}
	return kind + ":" + a + "~" + b
}

// Plan derives every probe's tasks. coreSite is where the core runs (extra checks run there by default).
func Plan(t *Topology, probes []Probe, coreSite string) []*Task {
	pl := &planner{t: t, probes: probes}
	bySite := map[string][]Probe{}
	for _, p := range probes {
		if p.Site != "" {
			bySite[p.Site] = append(bySite[p.Site], p)
		}
	}
	for _, ps := range bySite {
		sort.Slice(ps, func(i, j int) bool { return ps[i].Name < ps[j].Name })
	}
	pl.bySite = bySite
	for _, p := range probes {
		if p.Site == "" || t.Site(p.Site) == nil {
			continue
		}
		pl.forProbe(p, coreSite)
	}
	// slots: every probe gets its own share of each interval (sorted by name), so no two probes – of one site or
	// of different sites – send their burst to the same target at the same time (small routers answer only about
	// one ping per second to their own address); within its share a check is placed by its id
	names := make([]string, 0, len(probes))
	for _, p := range probes {
		names = append(names, p.Name)
	}
	sort.Strings(names)
	order := map[string]int{}
	for i, n := range names {
		order[n] = i
	}
	for _, tk := range pl.out {
		if tk.Trace || tk.Kind == KReport {
			continue
		}
		share := tk.Interval / max(1, len(names))
		tk.Slot = 1 + (order[tk.Probe]*share+slotSpread(tk.Target+tk.ID, max(1, share-6)))%tk.Interval
	}
	sort.Slice(pl.out, func(i, j int) bool { return pl.out[i].Key() < pl.out[j].Key() })
	return pl.out
}

// slotSpread spreads checks of one probe over its share of the interval (not all at second 0).
func slotSpread(id string, span int) int {
	if span <= 1 {
		return 0
	}
	h := 0
	for _, c := range id {
		h = h*31 + int(c)
	}
	if h < 0 {
		h = -h
	}
	return h % span
}

type planner struct {
	t      *Topology
	probes []Probe
	bySite map[string][]Probe
	out    []*Task
}

func (pl *planner) add(p Probe, tk *Task) {
	if pl.t.Skip[tk.ID+"|"+p.Name] {
		return
	}
	tk.Probe = p.Name
	tk.From = p.Site
	if tk.Interval == 0 {
		tk.Interval = 60
	}
	// dedupe components, keep order
	seen := map[string]bool{}
	path := tk.Path[:0:0]
	for _, c := range tk.Path {
		if c != "" && !seen[c] {
			seen[c] = true
			path = append(path, c)
		}
	}
	tk.Path = path
	if tk.Kind == KPublic || tk.Kind == KISP {
		tk.NoLoss = true
	} else if last := path[len(path)-1]; strings.HasPrefix(last, "box:") && tk.Spec.Kind == checks.Ping {
		if h := pl.t.Hosts[last[4:]]; h != nil && h.Kind == "router" {
			tk.NoLoss = true
		}
	}
	pl.out = append(pl.out, tk)
	if tk.Kind == KAnchor || tk.Kind == KPublic {
		tr := *tk
		tr.Spec.ID = "tr:" + tk.ID
		tr.Spec.Kind = checks.Trace
		tr.Interval = 300
		tr.Trace = true
		pl.out = append(pl.out, &tr)
	}
}

// out: from the probe's site to the internet
func out(p Probe) []string {
	return []string{"probe:" + p.Name, "lan:" + p.Site, "uplink:" + p.Site}
}

// hop: from site a into site b over NetBird (ends on b's LAN)
func hop(a, b string) []string {
	if a == b {
		return []string{"lan:" + a}
	}
	return []string{"uplink:" + a, pair("route", a, b), pair("mesh", a, b), "uplink:" + b, "lan:" + b}
}

func (pl *planner) isLAN(site, addr string) bool {
	return addr != "" && pl.t.SiteOfAddr(addr) == site && site != ""
}

func private(addr string) bool {
	a, err := netip.ParseAddr(addr)
	return err == nil && (a.IsPrivate() || netip.MustParsePrefix("100.64.0.0/10").Contains(a))
}

func (pl *planner) forProbe(p Probe, coreSite string) {
	t := pl.t
	s := t.Site(p.Site)
	// 1. anchors
	for _, a := range t.Anchors {
		pl.add(p, &Task{Spec: checks.Spec{ID: "anchor:" + a, Kind: checks.Ping, Target: a}, Kind: KAnchor, Name: "Internet " + a,
			Subject: a, Path: append(out(p), pair("route", p.Site, a), "anchor:"+a)})
	}
	// 2. other sites: public address, mesh to their probes, gateways, routed LAN hosts
	for _, o := range t.Sites {
		if o.ID == p.Site {
			continue
		}
		if target := firstNonEmpty(o.PublicIP, o.PublicName); target != "" && (len(pl.bySite[o.ID]) > 0 || !o.External) {
			spec := checks.Spec{ID: "pub:" + o.ID, Kind: checks.Ping, Target: target}
			if port, ok := strings.CutPrefix(o.PublicCheck, "tcp "); ok {
				spec.Kind, spec.Port = checks.TCP, atoi(port)
			}
			path := append(out(p), pair("route", p.Site, o.ID), "uplink:"+o.ID)
			if o.Router != "" {
				path = append(path, "box:"+o.Router)
			}
			pl.add(p, &Task{Spec: spec, Kind: KPublic, Name: o.Label + " public address", To: o.ID, Subject: o.ID, Path: path})
		}
		for _, q := range pl.bySite[o.ID] {
			if q.MeshIP == "" || p.MeshIP == "" {
				continue
			}
			pl.add(p, &Task{Spec: checks.Spec{ID: "mesh:" + q.Name, Kind: checks.Ping, Target: q.MeshIP}, Kind: KMesh,
				Name: "Probe " + q.Name + " (mesh)", To: o.ID, Subject: q.Name,
				Path: append([]string{"probe:" + p.Name, "lan:" + p.Site}, append(hop(p.Site, o.ID), "probe:"+q.Name)...)})
		}
		if o.External || p.MeshIP == "" || s.External {
			continue // no LAN behind a provider box; a probe without NetBird can't route
		}
		for _, g := range o.Gateways {
			h := t.Hosts[g]
			if h == nil || h.MeshIP == "" {
				continue
			}
			pl.add(p, &Task{Spec: checks.Spec{ID: "gwmesh:" + g, Kind: checks.Ping, Target: h.MeshIP}, Kind: KGateway,
				Name: h.Label + " (mesh)", To: o.ID, Subject: g,
				Path: append([]string{"probe:" + p.Name, "lan:" + p.Site}, append(hop(p.Site, o.ID), "box:"+g)...)})
		}
		var routed []string
		if o.Router != "" {
			routed = append(routed, o.Router)
		}
		for _, g := range o.Gateways {
			if h := t.Hosts[g]; h != nil && h.Address != "" {
				routed = append(routed, g)
			}
		}
		for _, id := range routed {
			h := t.Hosts[id]
			if h == nil || !pl.isLAN(o.ID, h.Address) {
				continue
			}
			pl.add(p, &Task{Spec: checks.Spec{ID: "routed:" + id, Kind: checks.Ping, Target: h.Address}, Kind: KRouted,
				Name: h.Label + " (LAN, routed)", To: o.ID, Subject: id,
				Path: append([]string{"probe:" + p.Name, "lan:" + p.Site}, append(hop(p.Site, o.ID)[:len(hop(p.Site, o.ID))-1], "gw:"+o.ID, "lan:"+o.ID, "box:"+id)...)})
		}
	}
	// 3. own site: partner probes, hosts, backends
	for _, q := range pl.bySite[p.Site] {
		if q.Name == p.Name {
			continue
		}
		addr := ""
		for _, a := range q.LANIPs {
			if pl.isLAN(p.Site, a) {
				addr = a
				break
			}
		}
		if addr == "" && q.MeshIP != "" && p.MeshIP != "" {
			addr = q.MeshIP
		}
		if addr != "" {
			pl.add(p, &Task{Spec: checks.Spec{ID: "partner:" + q.Name, Kind: checks.Ping, Target: addr}, Kind: KPartner,
				Name: "Probe " + q.Name, To: p.Site, Subject: q.Name, Path: []string{"probe:" + p.Name, "lan:" + p.Site, "probe:" + q.Name}})
		}
	}
	for _, h := range sortedHosts(t) {
		if h.Site != p.Site || h.Off || h.NoCheck || h.Role == RoleClient || h.Role == RoleIgnore || h.Kind == "external" {
			continue
		}
		if !pl.isLAN(p.Site, h.Address) || h.ID == p.Host {
			continue
		}
		pl.add(p, &Task{Spec: checks.Spec{ID: "host:" + h.ID, Kind: checks.Ping, Target: h.Address}, Kind: KLocal,
			Name: h.Label, To: p.Site, Subject: h.ID, Path: []string{"probe:" + p.Name, "lan:" + p.Site, "box:" + h.ID}})
	}
	seenBE := map[string]bool{}
	for _, sv := range t.Services {
		if !sv.Monitor || sv.NoBackendCheck {
			continue
		}
		for i, b := range append([]Backend{deref(sv.Backend)}, sv.Then...) {
			if b.Addr == "" || b.Port == 0 {
				continue
			}
			local := pl.isLAN(p.Site, b.Addr)
			external := !private(b.Addr) && p.Site == coreSite && pl.t.SiteOfAddr(b.Addr) == ""
			if !local && !external {
				continue
			}
			id := "be:" + b.Addr + ":" + strconv.Itoa(b.Port)
			if seenBE[id] {
				continue
			}
			seenBE[id] = true
			spec := checks.Spec{ID: id, Kind: checks.TCP, Target: b.Addr, Port: b.Port}
			if i == 0 && (b.Proto == "http" || b.Proto == "https") {
				spec = checks.Spec{ID: id, Kind: checks.Backend, Target: b.Proto + "://" + hostPort(b.Addr, b.Port) + "/", Host: sv.Domain}
			}
			path := []string{"probe:" + p.Name, "lan:" + p.Site, "box:" + b.Host, "backend:" + b.Addr + ":" + strconv.Itoa(b.Port)}
			if external {
				path = append(out(p), pair("route", p.Site, firstNonEmpty(b.Host, b.Addr)), "box:"+b.Host, "backend:"+b.Addr+":"+strconv.Itoa(b.Port))
			}
			label := sv.Domain + " backend"
			if i > 0 {
				label = sv.Domain + " backend :" + strconv.Itoa(b.Port)
			}
			pl.add(p, &Task{Spec: spec, Kind: KBackend, Name: label, To: p.Site, Subject: b.Host, Path: path, Service: sv.Domain})
		}
	}
	// 4. services: end to end through the public entry (http), L4 ports of local instances
	for _, sv := range t.Services {
		if !sv.Monitor {
			continue
		}
		if sv.Mode == "http" {
			if len(t.Entry) == 0 {
				continue
			}
			path := pl.entryPath(p)
			path = append(path, "proxy:"+sv.Cluster)
			if sv.Reaches && sv.Backend != nil {
				path = append(path, pl.fromProxy(sv)...)
			}
			if !sv.Reaches && (sv.Auth == "sso" || sv.Auth == "mixed") {
				// "/" answers with the sign-in redirect, which the proxy asks the management for on every request
				// without a session: all SSO services failing together (and only they) is one cause, not one each
				path = append(path, "auth:"+sv.Cluster)
			}
			path = append(path, "svc:"+sv.Domain)
			pl.add(p, &Task{Spec: checks.Spec{ID: "svc:" + sv.Domain, Kind: checks.HTTP, Target: "https://" + sv.Domain + "/", Interval: 120},
				Kind: KService, Name: sv.Domain, Subject: sv.Domain, Path: path})
			continue
		}
		if sv.Mode != "tcp" && sv.Mode != "tls" || sv.Port == 0 {
			continue
		}
		for _, inst := range sv.Instance {
			h := t.Hosts[inst]
			if h == nil || h.Site != p.Site || !pl.isLAN(p.Site, h.Address) || !allowedFrom(sv.Allowed, p.LANIPs) {
				continue
			}
			path := []string{"probe:" + p.Name, "lan:" + p.Site, "box:" + inst, "proxy:" + sv.Cluster}
			if sv.Backend != nil {
				path = append(path, pl.backendFrom(h.Site, *sv.Backend)...)
			}
			path = append(path, "svc:"+sv.Domain)
			pl.add(p, &Task{Spec: checks.Spec{ID: "l4:" + sv.Domain + "@" + inst, Kind: checks.TCP, Target: h.Address, Port: sv.Port, Hold: 3, Count: 1},
				Kind: KL4, Name: sv.Domain + " via " + h.Label, To: p.Site, Subject: sv.Domain, Path: path})
		}
	}
	// 4b. the provider's first router and the HTTPS port of entry hosts in the probe's own site
	if ip := t.ISP[p.Site]; ip != "" && !pl.extraTargets(ip) {
		path := []string{"probe:" + p.Name, "lan:" + p.Site}
		if s.Router != "" {
			path = append(path, "box:"+s.Router)
		}
		path = append(path, "uplink:"+p.Site, "isp:"+p.Site)
		pl.add(p, &Task{Spec: checks.Spec{ID: "isp:" + p.Site, Kind: checks.Ping, Target: ip}, Kind: KISP,
			Name: s.Label + " provider's first router (" + ip + ")", To: p.Site, Subject: p.Site, Path: path})
	}
	for _, id := range t.Entry {
		h := t.Hosts[id]
		if h == nil || h.Site != p.Site || h.ID == p.Host || !pl.isLAN(p.Site, h.Address) || pl.extraTargets(h.Address+":443") {
			continue
		}
		pl.add(p, &Task{Spec: checks.Spec{ID: "entry:" + id, Kind: checks.TCP, Target: h.Address, Port: 443}, Kind: KEntry,
			Name: h.Label + " :443 (public way in)", To: p.Site, Subject: id, Path: []string{"probe:" + p.Name, "lan:" + p.Site, "box:" + id, "entry:" + id}})
	}
	// 5. extra checks
	for _, x := range t.Extras {
		if !runsHere(x.From, p, coreSite, t, x.At) {
			continue
		}
		spec := checks.Spec{ID: "x:" + x.Name, Kind: x.Kind, Target: x.Target, Port: x.Port}
		if x.Kind == checks.HTTP {
			spec.Interval = 120
		}
		pl.add(p, &Task{Spec: spec, Kind: KExtra, Name: x.Name, Subject: x.At, Path: append(pl.towards(p, x.At, x.Target), "x:"+x.Name)})
	}
	// 6. DNS names of sites (from the core's site only; DDNS lags – a failure alone opens after 30 min)
	if p.Site == coreSite {
		for _, o := range t.Sites {
			if o.PublicName == "" || o.PublicIP == "" {
				continue
			}
			pl.add(p, &Task{Spec: checks.Spec{ID: "dns:" + o.ID, Kind: checks.DNS, Target: o.PublicName, Expect: []string{o.PublicIP}, Interval: 120},
				Kind: KDNS, Name: o.PublicName + " → " + o.PublicIP, To: o.ID, Subject: o.ID, OpenAfter: 30,
				Path: append(out(p), "x:dns:"+o.PublicName)})
		}
	}
	// 7. the probe's reports reaching the core (judged by the core from its silence)
	if !p.Core {
		for _, b := range pl.probes {
			if b.Core {
				path := append([]string{"probe:" + p.Name, "lan:" + p.Site}, hop(p.Site, b.Site)...)
				path = append(path, "probe:"+b.Name)
				pl.add(p, &Task{Spec: checks.Spec{ID: "report", Kind: KReport, Interval: 60}, Kind: KReport,
					Name: "Reports from " + p.Name, To: b.Site, Subject: p.Name, Path: path})
			}
		}
	}
}

// entryPath: from the probe through the public entry hosts to the proxy host.
func (pl *planner) entryPath(p Probe) []string {
	t := pl.t
	var path []string
	prev := ""
	for i, id := range t.Entry {
		h := t.Hosts[id]
		if h == nil {
			continue
		}
		site := h.Site
		if i == 0 {
			switch {
			case id == p.Host:
				path = []string{"probe:" + p.Name}
			case site == p.Site:
				path = []string{"probe:" + p.Name, "lan:" + p.Site, "uplink:" + p.Site}
			default:
				path = append(out(p), pair("route", p.Site, site), "uplink:"+site)
			}
		} else if site != prev {
			path = append(path, hop(prev, site)...)
		} else {
			path = append(path, "lan:"+site)
		}
		path = append(path, "box:"+id)
		prev = site
	}
	return path
}

// fromProxy: from the cluster's proxy host to the service's backend (and what it continues to).
func (pl *planner) fromProxy(sv *Service) []string {
	site := ""
	if len(sv.Instance) > 0 {
		if h := pl.t.Hosts[sv.Instance[0]]; h != nil {
			site = h.Site
		}
	}
	path := pl.backendFrom(site, *sv.Backend)
	for _, b := range sv.Then {
		path = append(path, "backend:"+b.Addr+":"+strconv.Itoa(b.Port))
	}
	return path
}

// backendFrom: a proxy in site `from` reaching a backend (its embedded NetBird client goes through the gateways).
func (pl *planner) backendFrom(from string, b Backend) []string {
	be := "backend:" + b.Addr + ":" + strconv.Itoa(b.Port)
	to := pl.t.SiteOfAddr(b.Addr)
	if b.Host != "" && pl.t.Hosts[b.Host] != nil && pl.t.Hosts[b.Host].Site != "" {
		to = pl.t.Hosts[b.Host].Site
	}
	if b.Direct || to == "" {
		return []string{"uplink:" + from, pair("route", from, firstNonEmpty(b.Host, b.Addr)), "box:" + b.Host, be}
	}
	var path []string
	if to != from {
		path = append(path, "uplink:"+from, pair("route", from, to), pair("mesh", from, to), "uplink:"+to)
	}
	return append(path, "gw:"+to, "lan:"+to, "box:"+b.Host, be)
}

// towards: the generic path from a probe to a box or site (extra checks), for a target address or name.
func (pl *planner) towards(p Probe, at, target string) []string {
	t := pl.t
	host, _ := splitHostPort(target)
	if i := strings.Index(host, "://"); i >= 0 {
		host = strings.SplitN(host[i+3:], "/", 2)[0]
	}
	pub := !private(host)
	if h := t.Hosts[at]; h != nil {
		switch {
		case h.Site == "":
			return append(out(p), pair("route", p.Site, at), "box:"+at)
		case h.Site == p.Site && pub:
			return append(out(p), "box:"+at)
		case h.Site == p.Site:
			return []string{"probe:" + p.Name, "lan:" + p.Site, "box:" + at}
		case pub:
			return append(out(p), pair("route", p.Site, h.Site), "uplink:"+h.Site, "box:"+at)
		default:
			r := hop(p.Site, h.Site)
			return append(append([]string{"probe:" + p.Name, "lan:" + p.Site}, r[:len(r)-1]...), "gw:"+h.Site, "lan:"+h.Site, "box:"+at)
		}
	}
	if s := t.Site(at); s != nil {
		if at == p.Site {
			return out(p)
		}
		return append(out(p), pair("route", p.Site, at), "uplink:"+at)
	}
	if !pub {
		if site := t.SiteOfAddr(host); site == p.Site {
			return []string{"probe:" + p.Name, "lan:" + p.Site}
		}
	}
	return out(p)
}

// extraTargets: an extra check already measures this target ("addr" or "addr:port").
func (pl *planner) extraTargets(target string) bool {
	for _, x := range pl.t.Extras {
		t := x.Target
		if x.Port > 0 {
			t += ":" + strconv.Itoa(x.Port)
		}
		if t == target {
			return true
		}
	}
	return false
}

func runsHere(from string, p Probe, coreSite string, t *Topology, at string) bool {
	switch {
	case from == "":
		return p.Site == coreSite
	case from == "all":
		return true
	case from == "outside":
		site := at
		if h := t.Hosts[at]; h != nil {
			site = h.Site
		}
		return p.Site != site
	}
	s := t.Site(p.Site)
	return strings.EqualFold(from, p.Site) || (s != nil && strings.EqualFold(from, s.Label))
}

func allowedFrom(allowed, addrs []string) bool {
	if len(allowed) == 0 {
		return true
	}
	for _, c := range allowed {
		pfx, err := netip.ParsePrefix(c)
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if ip, err := netip.ParseAddr(a); err == nil && pfx.Contains(ip) {
				return true
			}
		}
	}
	return false
}

func sortedHosts(t *Topology) []*Host {
	out := make([]*Host, 0, len(t.Hosts))
	for _, h := range t.Hosts {
		out = append(out, h)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func deref(b *Backend) Backend {
	if b == nil {
		return Backend{}
	}
	return *b
}

func hostPort(a string, p int) string {
	if strings.Contains(a, ":") {
		return "[" + a + "]:" + strconv.Itoa(p)
	}
	return fmt.Sprintf("%s:%d", a, p)
}

func atoi(s string) int { n, _ := strconv.Atoi(strings.TrimSpace(s)); return n }

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}
