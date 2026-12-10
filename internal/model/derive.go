package model

import (
	"fmt"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/yniverz/netmap/internal/facts"
	"github.com/yniverz/netmap/internal/netbird"
	"github.com/yniverz/netmap/internal/overlay"
	"github.com/yniverz/netmap/internal/proxmox"
)

// DNSInfo is what the server looked up for Derive.
type DNSInfo struct {
	A    map[string][]string `json:"a"`    // name -> IPv4 addresses (public DNS)
	MX   map[string][]string `json:"mx"`   // domain -> mail exchangers
	Open map[string]bool     `json:"open"` // "host:port" -> accepted a TCP connection
}

// DNSNames: what Derive wants looked up – service domains, their zones (MX) and the NetBird endpoints.
func DNSNames(s *netbird.Snapshot, k facts.Learned) (names, zones []string) {
	seen := map[string]bool{}
	add := func(list *[]string, v, kind string) {
		if v != "" && !seen[kind+v] {
			seen[kind+v] = true
			*list = append(*list, v)
		}
	}
	if s != nil {
		for _, sv := range s.Services {
			if !sv.Enabled {
				continue
			}
			if sv.Mode == "" || sv.Mode == "http" {
				add(&names, sv.Domain, "a:")
			}
			add(&zones, zoneOf(sv.Domain), "z:")
		}
	}
	for _, u := range netbirdURLs(k.NetBird) {
		add(&names, hostOf(u.url), "a:")
	}
	return
}

// zoneOf: the registrable domain, roughly (the last two labels).
func zoneOf(d string) string {
	parts := strings.Split(strings.TrimSuffix(d, "."), ".")
	if len(parts) < 2 {
		return ""
	}
	return strings.Join(parts[len(parts)-2:], ".")
}

type nbURL struct{ name, url, check string }

// netbirdURLs: the NetBird endpoints as HTTPS checks (stun is UDP – left out).
func netbirdURLs(n facts.NetBird) []nbURL {
	norm := func(raw string) string {
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" {
			return ""
		}
		switch u.Scheme {
		case "rels":
			u.Scheme = "https"
		case "rel":
			u.Scheme = "http"
		case "https", "http":
		default:
			return ""
		}
		if u.Scheme == "https" && u.Port() == "443" || u.Scheme == "http" && u.Port() == "80" {
			u.Host = u.Hostname()
		}
		u.Path, u.RawQuery = "", ""
		return u.String()
	}
	var out []nbURL
	if b := norm(n.Management); b != "" {
		out = append(out, nbURL{"NetBird management", b, b + "/api/instance"})
	}
	if b := norm(n.Signal); b != "" {
		out = append(out, nbURL{"NetBird signal", b, b + "/"})
	}
	var relays []string
	for _, r := range n.Relays {
		if b := norm(r); b != "" {
			relays = append(relays, b)
		}
	}
	sort.Strings(relays)
	for _, b := range relays {
		name := "NetBird relay"
		if len(relays) > 1 {
			name += " " + hostOf(b)
		}
		out = append(out, nbURL{name, b, b + "/"})
	}
	return out
}

func hostOf(u string) string {
	p, err := url.Parse(u)
	if err != nil {
		return ""
	}
	return p.Hostname()
}

var mailPorts = []struct {
	port int
	name string
}{{25, "Mail SMTP"}, {465, "Mail SMTPS"}, {587, "Mail submission"}, {993, "Mail IMAPS"}}

// MailProbes: "host:port" pairs the server should try to connect to (the mail ports of MX hosts).
func MailProbes(d DNSInfo) []string {
	var out []string
	seen := map[string]bool{}
	for _, hosts := range d.MX {
		for _, h := range hosts {
			for _, p := range mailPorts[1:] {
				hp := h + ":" + strconv.Itoa(p.port)
				if !seen[hp] {
					seen[hp] = true
					out = append(out, hp)
				}
			}
		}
	}
	sort.Strings(out)
	return out
}

// Derive fills in what the probes and the live data say, wherever the overlay doesn't say it itself: the site
// routers, addresses of VMs without a guest agent, guests that may be off, the public way in, and checks of
// the NetBird endpoints and of mail servers at a site. It returns the overlay to build with, the Proxmox data
// with learned guest addresses, and a note per derived thing.
func Derive(o *overlay.Overlay, s *netbird.Snapshot, pve []proxmox.Cluster, k facts.Learned, d DNSInfo) (*overlay.Overlay, []proxmox.Cluster, []string) {
	var notes []string
	// ---- guest addresses from their MACs
	out := make([]proxmox.Cluster, len(pve))
	for i, cl := range pve {
		out[i] = cl
		out[i].Guests = append([]proxmox.Guest(nil), cl.Guests...)
		for j := range out[i].Guests {
			g := &out[i].Guests[j]
			if len(g.IPs) > 0 || g.Status != "running" {
				continue
			}
			for _, m := range g.MACs {
				if ip := k.MACs[strings.ToLower(m)]; ip != "" {
					g.IPs = []string{ip}
					notes = append(notes, fmt.Sprintf("address of %s: %s (its MAC in a probe's neighbour table)", g.Name, ip))
					break
				}
			}
		}
	}
	if o == nil || o.Lean == nil {
		return o, out, notes
	}
	src := o.Lean
	l := *src
	l.Hosts = append([]overlay.LeanHost(nil), src.Hosts...)
	l.Checks = append([]overlay.Check(nil), src.Checks...)
	l.CheckAt = append([]string(nil), src.CheckAt...)
	l.CheckFrom = append([]string(nil), src.CheckFrom...)
	for len(l.CheckAt) < len(l.Checks) {
		l.CheckAt = append(l.CheckAt, "")
	}
	for len(l.CheckFrom) < len(l.Checks) {
		l.CheckFrom = append(l.CheckFrom, "")
	}
	l.Roles = map[string]string{}
	for kk, v := range src.Roles {
		l.Roles[kk] = v
	}

	// ---- addresses already standing for a box
	taken := map[string]bool{}
	for _, h := range l.Hosts {
		taken[h.Address] = true
	}
	for _, e := range l.Extend {
		taken[e.Address] = true
	}
	if s != nil {
		for _, n := range s.Networks {
			for _, r := range n.ResourceList {
				if r.Type == "host" {
					taken[strings.TrimSuffix(r.Address, "/32")] = true
				}
			}
		}
	}
	for _, cl := range out {
		for _, n := range cl.Nodes {
			taken[n.IP] = true
		}
		for _, g := range cl.Guests {
			for _, ip := range g.IPs {
				taken[ip] = true
			}
		}
	}
	id := func(s string) string { return strings.Trim(slugRe.ReplaceAllString(strings.ToLower(s), "-"), "-") }

	// ---- site routers: the default gateway the site's probes share – unless the overlay lists a router there
	siteNames := map[string]string{}
	hasRouter := map[string]bool{}
	for _, ls := range l.Sites {
		siteNames[strings.ToLower(ls.Name)] = ls.Name
		var ranges []netip.Prefix
		if s != nil {
			for _, n := range s.Networks {
				if !strings.EqualFold(n.Name, ls.Network) {
					continue
				}
				for _, r := range n.ResourceList {
					if p, err := netip.ParsePrefix(r.Address); err == nil && r.Type == "subnet" {
						ranges = append(ranges, p.Masked())
					}
				}
			}
		}
		for _, h := range l.Hosts {
			a, err := netip.ParseAddr(h.Address)
			if h.Kind != "router" || err != nil {
				continue
			}
			for _, p := range ranges {
				if p.Contains(a) || strings.EqualFold(h.Site, ls.Name) {
					hasRouter[strings.ToLower(ls.Name)] = true
				}
			}
		}
	}
	labels := make([]string, 0, len(k.Gateways))
	for lb := range k.Gateways {
		labels = append(labels, lb)
	}
	sort.Strings(labels)
	for _, lb := range labels {
		gw := k.Gateways[lb]
		name, ok := siteNames[strings.ToLower(lb)]
		if !ok || gw == "" || taken[gw] || hasRouter[strings.ToLower(lb)] {
			continue
		}
		taken[gw] = true
		l.Hosts = append(l.Hosts, overlay.LeanHost{ID: id(name) + "-router", Label: name + " router", Address: gw, Kind: "router",
			Note: "the default gateway of the site's probes"})
		notes = append(notes, fmt.Sprintf("%s router: %s (the probes' default gateway)", name, gw))
	}

	// ---- which box runs an instance of a proxy cluster: the instance's host address (NetBird fork endpoint)
	if s != nil && len(s.ProxyInstances) > 0 {
		marked := map[string]bool{}
		for _, h := range l.Hosts {
			if h.Proxy != "" {
				marked[strings.ToLower(h.ID)] = true
			}
		}
		for _, e := range l.Extend {
			if e.Cluster != "" {
				marked[strings.ToLower(e.Name)] = true
			}
		}
		owner := map[string]string{} // address -> box name
		for _, h := range l.Hosts {
			owner[h.Address] = h.ID
		}
		for _, e := range l.Extend {
			if e.Address != "" {
				owner[e.Address] = e.Name
			}
		}
		for _, cl := range out {
			for _, g := range cl.Guests {
				for _, ip := range g.IPs {
					owner[ip] = g.Name
				}
			}
		}
		l.Extend = append([]overlay.LeanExtend(nil), l.Extend...)
		for _, in := range s.ProxyInstances {
			for _, a := range in.Addresses {
				p, err := netip.ParsePrefix(a.IP)
				if err != nil || !p.Addr().Is4() || !p.Addr().IsPrivate() || netip.MustParsePrefix("172.16.0.0/12").Contains(p.Addr()) {
					continue // container bridges say nothing about the box
				}
				box := owner[p.Addr().String()]
				if box == "" || marked[strings.ToLower(box)] {
					continue
				}
				marked[strings.ToLower(box)] = true
				found := false
				for i := range l.Extend {
					if strings.EqualFold(l.Extend[i].Name, box) {
						l.Extend[i].Cluster, found = in.Cluster, true
					}
				}
				if !found {
					l.Extend = append(l.Extend, overlay.LeanExtend{Name: box, Cluster: in.Cluster})
				}
				notes = append(notes, fmt.Sprintf("%s runs an instance of proxy cluster %s (%s)", box, in.Cluster, p.Addr()))
			}
		}
	}

	// ---- guests that are not started with their node and not HA-managed may be off
	roleSet := map[string]bool{}
	for kk := range l.Roles {
		roleSet[strings.ToLower(kk)] = true
	}
	for _, cl := range out {
		for _, g := range cl.Guests {
			if g.OnBoot == nil || *g.OnBoot || g.HA != "" || roleSet[strings.ToLower(g.Name)] {
				continue
			}
			l.Roles[g.Name] = "intermittent"
			roleSet[strings.ToLower(g.Name)] = true
			notes = append(notes, g.Name+" may be off (not started at boot, not HA-managed)")
		}
	}

	// ---- peers by the public address they connect from
	peerAt := map[string]string{}
	if s != nil {
		for _, p := range s.Peers {
			if a, err := netip.ParseAddr(p.ConnectionIP); err == nil && !a.IsPrivate() {
				if _, dup := peerAt[p.ConnectionIP]; dup {
					peerAt[p.ConnectionIP] = "" // several peers behind one address: none of them is "the" box
				} else {
					peerAt[p.ConnectionIP] = p.Name
				}
			}
		}
	}
	peerFor := func(host string) string {
		for _, ip := range d.A[host] {
			if n := peerAt[ip]; n != "" {
				return n
			}
		}
		return ""
	}

	// ---- the public way in: the peer the service names resolve to, then the box of the NetBird proxy
	if len(l.EntryPublic) == 0 && s != nil {
		proxy := ""
		for _, e := range l.Extend {
			if e.Proxy != "" {
				proxy = e.Name + "/" + e.Proxy
			}
		}
		var ips []string
		for _, sv := range s.Services {
			if sv.Enabled && (sv.Mode == "" || sv.Mode == "http") {
				ips = append(ips, d.A[sv.Domain]...)
			}
		}
		if edge := peerAt[facts.Majority(ips)]; edge != "" && proxy != "" {
			l.EntryPublic = []string{"internet", edge, proxy}
			notes = append(notes, "public way in: internet → "+edge+" → "+proxy+" (where the service names point)")
		}
	}

	// ---- checks
	have := func(name, kind, target string, port int) bool {
		for _, c := range l.Checks {
			if strings.EqualFold(c.Name, name) || c.Kind == kind && c.Target == target && c.Port == port {
				return true
			}
		}
		return false
	}
	addCheck := func(c overlay.Check, at, from string) {
		l.Checks = append(l.Checks, c)
		l.CheckAt = append(l.CheckAt, at)
		l.CheckFrom = append(l.CheckFrom, from)
		where := ""
		if at != "" {
			where = " at " + at
		}
		notes = append(notes, fmt.Sprintf("check %q: %s %s%s, from %s", c.Name, c.Kind, c.Target+portSuffix(c.Port), where, from))
	}
	for _, u := range netbirdURLs(k.NetBird) {
		if have(u.name, "http", u.check, 0) {
			continue
		}
		addCheck(overlay.Check{Name: u.name, Kind: "http", Target: u.check}, peerFor(hostOf(u.url)), "all")
	}
	// mail servers at a site: a zone's MX that points at a site's public address, checked from the other sites
	siteOfIP := map[string]string{}
	for lb, ip := range k.PublicIPs {
		if name, ok := siteNames[strings.ToLower(lb)]; ok {
			siteOfIP[ip] = name
		}
	}
	zones := make([]string, 0, len(d.MX))
	for z := range d.MX {
		zones = append(zones, z)
	}
	sort.Strings(zones)
	seenMX := map[string]bool{}
	for _, z := range zones {
		for _, mx := range d.MX[z] {
			if seenMX[mx] {
				continue
			}
			seenMX[mx] = true
			site := ""
			for _, ip := range d.A[mx] {
				if n := siteOfIP[ip]; n != "" {
					site = n
				}
			}
			if site == "" {
				continue
			}
			for i, p := range mailPorts {
				if i > 0 && !d.Open[mx+":"+strconv.Itoa(p.port)] {
					continue
				}
				name := p.name + " " + mx
				if have(name, "tcp", mx, p.port) {
					continue
				}
				addCheck(overlay.Check{Name: name, Kind: "tcp", Target: mx, Port: p.port}, site, "outside")
			}
		}
	}
	no := *o
	no.Lean = &l
	return &no, out, notes
}

func portSuffix(p int) string {
	if p == 0 {
		return ""
	}
	return ":" + strconv.Itoa(p)
}
