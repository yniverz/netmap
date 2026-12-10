package model

import (
	"net/netip"
	"regexp"
	"sort"
	"strings"

	"github.com/yniverz/netmap/internal/netbird"
	"github.com/yniverz/netmap/internal/overlay"
	"github.com/yniverz/netmap/internal/proxmox"
)

// Expand returns the full overlay: the lean format expanded with the live data, the full format unchanged.
// Everything that reads the overlay (map, checks) must use this.
func Expand(o *overlay.Overlay, s *netbird.Snapshot, pve []proxmox.Cluster) *overlay.Overlay {
	if o == nil || o.Lean == nil {
		return o
	}
	return expandLean(o.Lean, s, pve)
}

// expandLean turns the short overlay format into a full overlay, placing everything it can from the live
// data:
//
//   - a site is a NetBird network: its broadest subnet resource is the site, narrower ones inside it become
//     LAN areas;
//   - hand-listed hosts and Proxmox clusters land in the site / LAN area whose range holds their address
//     (clusters: where most nodes are); hosts outside every site go to the top row (grouped by "group");
//   - a peer named in extend with a site that isn't a NetBird network gets a box of that name in the top row;
//   - peers that are no routing peer, run in no Proxmox guest and aren't named anywhere are "Roaming clients"
//     when they run a client OS (macOS, iOS, Android, Windows) – unless they are in a site right now (LAN address
//     in its range and connecting from the same public address as its routing peers); other peers are placed by
//     the usual rules;
//   - every site and top-row box hangs off "internet" (through the site's router if one is listed);
//   - NetBird host resources that nothing else stands for become boxes in their site, named after the resource;
//   - boxes that are the target of reverse-proxy services on two or more ports show their ports as chips.
//
// The layout is fixed: externals in the top row, sites in the order of the file below, roaming last.
func expandLean(l *overlay.Lean, s *netbird.Snapshot, pve []proxmox.Cluster) *overlay.Overlay {
	o := &overlay.Overlay{Title: l.Title, Internet: "internet", Extend: map[string]*overlay.Box{},
		Services: overlay.Services{Hints: map[string]overlay.ServiceHint{}}}
	id := func(s string) string { return strings.Trim(slugRe.ReplaceAllString(strings.ToLower(s), "-"), "-") }
	no := false
	noPing := map[string]bool{}
	for _, n := range l.NoPing {
		noPing[strings.ToLower(n)] = true
	}

	// ---- sites from NetBird networks
	type lan struct {
		res    string
		prefix netip.Prefix
		box    *overlay.Box
		hosts  []*overlay.Box // plain boxes: drawn side by side above the clusters
	}
	type site struct {
		name   string
		box    *overlay.Box
		prefix netip.Prefix // broadest subnet
		lans   []*lan
		router []*overlay.Box
		hosts  []*overlay.Box
		netID  string          // its NetBird network
		pubIPs map[string]bool // where its routing peers connect from
		rest   []*overlay.Box
	}
	var sites []*site
	siteByName := map[string]*site{}
	for _, ls := range l.Sites {
		st := &site{name: ls.Name, box: &overlay.Box{ID: id(ls.Name), Label: ls.Name, Style: "site", Note: ls.Note, PublicName: ls.PublicName, Location: ls.Location}}
		for _, n := range s.Networks {
			if !strings.EqualFold(n.Name, ls.Network) {
				continue
			}
			st.netID = n.ID
			var subs []lan
			for _, r := range n.ResourceList {
				if !r.Enabled || r.Type != "subnet" {
					continue
				}
				if p, err := netip.ParsePrefix(r.Address); err == nil {
					subs = append(subs, lan{res: r.Name, prefix: p.Masked()})
				}
			}
			sort.Slice(subs, func(i, j int) bool { return subs[i].prefix.Bits() < subs[j].prefix.Bits() })
			for i, x := range subs {
				if i == 0 {
					st.prefix = x.prefix
					st.box.Sub, st.box.Resources = x.prefix.String(), []string{x.res}
					continue
				}
				x := x
				x.box = &overlay.Box{ID: id(x.res), Label: strings.TrimPrefix(x.res, strings.SplitN(x.res, "-lan-", 2)[0]+"-lan-"),
					Sub: x.prefix.String(), Style: "lan", Resources: []string{x.res}}
				st.lans = append(st.lans, &x)
			}
		}
		sites = append(sites, st)
		siteByName[strings.ToLower(ls.Name)] = st
	}
	// where an address belongs: site + (optional) LAN area
	locate := func(addr string) (*site, *lan) {
		ip, err := netip.ParseAddr(addr)
		if err != nil {
			return nil, nil
		}
		for _, st := range sites {
			if !st.prefix.IsValid() || !st.prefix.Contains(ip) {
				continue
			}
			for _, ln := range st.lans {
				if ln.prefix.Contains(ip) {
					return st, ln
				}
			}
			return st, nil
		}
		return nil, nil
	}
	put := func(st *site, ln *lan, b *overlay.Box) {
		plain := b.Proxmox == "" && len(b.Children) == 0
		switch {
		case ln != nil && plain:
			ln.hosts = append(ln.hosts, b)
		case ln != nil:
			ln.box.Children = append(ln.box.Children, b)
		case b.Kind == "router":
			st.router = append(st.router, b)
		case plain:
			st.hosts = append(st.hosts, b)
		default:
			st.rest = append(st.rest, b)
		}
	}
	row := func(bs []*overlay.Box) []*overlay.Box {
		if len(bs) == 0 {
			return nil
		}
		return []*overlay.Box{{Dir: "row", Children: bs}}
	}

	// ---- top row: internet, extra boxes (peers outside the networks), groups, lone external hosts
	internet := &overlay.Box{ID: "internet", Label: "Internet", Kind: "external"}
	var extra []*overlay.Box
	extraBy := map[string]*overlay.Box{}
	topBox := func(name string) *overlay.Box {
		k := strings.ToLower(name)
		if b := extraBy[k]; b != nil {
			return b
		}
		b := &overlay.Box{ID: id(name), Label: name, Style: "site", Dir: "row"}
		extraBy[k] = b
		extra = append(extra, b)
		return b
	}
	var lone []*overlay.Box

	// ---- hosts
	ports := targetPorts(s)
	for _, h := range l.Hosts {
		b := &overlay.Box{ID: h.ID, Label: firstNonEmpty(h.Label, h.ID), Address: h.Address, Kind: h.Kind, Note: h.Note, Sub: h.Sub, Monitor: h.Monitor, ProxyCluster: h.Proxy}
		if b.Sub == "" && h.Address != "" {
			b.Sub = h.Address
		}
		if ports[h.Address] >= 2 {
			b.Chips = true
		}
		st, ln := locate(h.Address)
		if h.Site != "" {
			st, ln = siteByName[strings.ToLower(h.Site)], nil
		}
		switch {
		case st != nil:
			put(st, ln, b)
		case h.Group != "":
			if b.Kind == "" {
				b.Kind = "external"
			}
			g := topBox(h.Group)
			g.Children = append(g.Children, b)
		default:
			if b.Kind == "" {
				b.Kind = "external"
			}
			if h.Site != "" { // a site that isn't a NetBird network
				g := topBox(h.Site)
				g.Children = append(g.Children, b)
			} else {
				lone = append(lone, b)
			}
		}
	}

	// ---- Proxmox clusters: where most nodes are
	guestNames := map[string]bool{}
	for _, cl := range pve {
		for _, g := range cl.Guests {
			guestNames[strings.ToLower(g.Name)] = true
		}
		votes := map[*site]int{}
		lanVotes := map[*lan]int{}
		var best *site
		for _, n := range cl.Nodes {
			st, ln := locate(n.IP)
			if st == nil {
				continue
			}
			votes[st]++
			if best == nil || votes[st] > votes[best] {
				best = st
			}
			if ln != nil {
				lanVotes[ln]++
			}
		}
		b := &overlay.Box{Proxmox: cl.Name} // ids come from netmap (a one-node cluster is named after its node)
		if best == nil {
			topBox("Proxmox").Children = append(topBox("Proxmox").Children, b)
			continue
		}
		var bestLan *lan
		for ln, v := range lanVotes {
			if v*2 > len(cl.Nodes) && (bestLan == nil || v > lanVotes[bestLan]) {
				bestLan = ln
			}
		}
		put(best, bestLan, b)
	}

	// ---- extend: guests get additions; peers outside the networks get a box
	used := map[string]bool{}
	partID := func(owner, part string) string { return id(owner) + "-" + id(part) }
	ownerIP := map[string]string{} // guest name -> its first address (for "name :port" parts)
	for _, cl := range pve {
		for _, g := range cl.Guests {
			if len(g.IPs) > 0 {
				ownerIP[strings.ToLower(g.Name)] = g.IPs[0]
			}
		}
	}
	portRe := regexp.MustCompile(`\s:(\d+)$`)
	for _, e := range l.Extend {
		var children []*overlay.Box
		if len(e.Parts) > 0 {
			row := &overlay.Box{Dir: "row"}
			for _, p := range e.Parts {
				kind := "service"
				if strings.EqualFold(p, e.Proxy) {
					kind = "proxy"
					o.Services.Proxy = partID(e.Name, p)
				}
				pb := &overlay.Box{ID: partID(e.Name, p), Label: p, Kind: kind}
				// "web :3009" in a box with a known address: that host:port is this part (port check, service targets)
				if m := portRe.FindStringSubmatch(p); m != nil {
					if ip := firstNonEmpty(e.Address, ownerIP[strings.ToLower(e.Name)]); ip != "" {
						pb.Endpoints = []string{ip + ":" + m[1]}
					}
				}
				row.Children = append(row.Children, pb)
			}
			children = append(children, row)
		}
		if len(e.Peers) > 0 {
			row := &overlay.Box{Dir: "row"}
			for _, p := range e.Peers {
				used[strings.ToLower(p)] = true
				pb := &overlay.Box{Peer: p, Sub: "inside " + e.Name}
				if noPing[strings.ToLower(p)] {
					pb.Monitor = &no
				}
				row.Children = append(row.Children, pb)
			}
			children = append(children, row)
		}
		if guestNames[strings.ToLower(e.Name)] || e.Site == "" {
			x := &overlay.Box{Label: e.Label, Sub: e.Sub, Note: e.Note, Address: e.Address, Hidden: e.Hidden, Children: children, PublicName: e.PublicName, ProxyCluster: e.Cluster}
			if noPing[strings.ToLower(e.Name)] {
				x.Monitor = &no
			}
			o.Extend[e.Name] = x
			continue
		}
		// a peer with its own place (e.g. a VPS): its box in that site
		used[strings.ToLower(e.Name)] = true
		pb := &overlay.Box{Peer: e.Name, ID: id(e.Name), Label: e.Label, Note: e.Note, PublicName: e.PublicName, ProxyCluster: e.Cluster}
		group := append([]*overlay.Box{pb}, children...) // its parts next to it, in the same box
		if st := siteByName[strings.ToLower(e.Site)]; st != nil {
			st.rest = append(st.rest, &overlay.Box{Dir: "row", Children: group})
		} else {
			tb := topBox(e.Site)
			tb.Children = append(tb.Children, group...)
			if len(e.Location) == 2 {
				tb.Location = e.Location
			}
		}
	}
	// NetBird host resources nothing else stands for (no listed host, no Proxmox guest or node, no extend
	// address) become boxes of their own, named after the resource, in the site / LAN area holding them
	taken := map[string]bool{}
	for _, h := range l.Hosts {
		taken[h.Address] = true
	}
	for _, e := range l.Extend {
		taken[e.Address] = true
	}
	for _, cl := range pve {
		for _, n := range cl.Nodes {
			taken[n.IP] = true
		}
		for _, g := range cl.Guests {
			for _, ip := range g.IPs {
				taken[ip] = true
			}
		}
	}
	for _, n := range s.Networks {
		for _, r := range n.ResourceList {
			if !r.Enabled || r.Type != "host" {
				continue
			}
			addr := strings.TrimSuffix(r.Address, "/32")
			if taken[addr] {
				continue
			}
			st, ln := locate(addr)
			if st == nil {
				continue // outside every site: the usual "(auto)" box shows it
			}
			taken[addr] = true
			b := &overlay.Box{ID: id(r.Name), Label: r.Name, Address: addr, Sub: addr, Note: r.Description}
			if ports[addr] >= 2 {
				b.Chips = true
			}
			put(st, ln, b)
		}
	}
	// guests that serve two or more ports get chips (unless extended otherwise)
	for _, cl := range pve {
		for _, g := range cl.Guests {
			n := 0
			for _, ip := range g.IPs {
				n += ports[ip]
			}
			if x := o.Extend[g.Name]; x != nil && x.Address != "" {
				n += ports[x.Address]
			}
			if n >= 2 {
				if o.Extend[g.Name] == nil {
					o.Extend[g.Name] = &overlay.Box{}
				}
				o.Extend[g.Name].Chips = true
			}
		}
	}
	// no_ping for guests without an extend entry
	for _, cl := range pve {
		for _, g := range cl.Guests {
			if noPing[strings.ToLower(g.Name)] {
				if o.Extend[g.Name] == nil {
					o.Extend[g.Name] = &overlay.Box{}
				}
				o.Extend[g.Name].Monitor = &no
			}
		}
	}

	// ---- roaming peers
	routers := map[string]bool{}
	connIP := map[string]string{}
	for _, p := range s.Peers {
		connIP[p.ID] = p.ConnectionIP
	}
	netRouters := map[string][]string{} // network id -> routing peer ids
	for _, n := range s.Networks {
		for _, r := range n.RouterList {
			if !r.Enabled {
				continue
			}
			if r.Peer != "" {
				routers[r.Peer] = true
				netRouters[n.ID] = append(netRouters[n.ID], r.Peer)
			}
			for _, g := range r.PeerGroups {
				for _, p := range s.Peers {
					for _, pg := range p.Groups {
						if pg.ID == g {
							routers[p.ID] = true
							netRouters[n.ID] = append(netRouters[n.ID], p.ID)
						}
					}
				}
			}
		}
	}
	for _, st := range sites {
		st.pubIPs = map[string]bool{}
		for _, id := range netRouters[st.netID] {
			if ip := connIP[id]; ip != "" {
				st.pubIPs[ip] = true
			}
		}
	}
	// a laptop/phone is in a site right now when its LAN address is in the site's range AND it connects from
	// where the site connects from: the same public address as the site's routing peers, or an address inside
	// the site (management in that network sees LAN addresses). Private ranges repeat everywhere – a café
	// on 192.168.4.x is not the site with 192.168.4.0/24.
	hereNow := func(p netbird.Peer) (*site, *lan) {
		for _, a := range p.NetworkAddresses {
			pre, err := netip.ParsePrefix(a.NetIP)
			if err != nil || !pre.Addr().Is4() {
				continue
			}
			st, ln := locate(pre.Addr().String())
			if st == nil {
				continue
			}
			if c, _ := locate(p.ConnectionIP); st.pubIPs[p.ConnectionIP] || c == st {
				return st, ln
			}
		}
		return nil, nil
	}
	var roaming []*overlay.Box
	for _, p := range s.Peers {
		if routers[p.ID] || used[strings.ToLower(p.Name)] || guestNames[strings.ToLower(p.Name)] || guestNames[strings.ToLower(p.Hostname)] {
			continue
		}
		// laptops and phones move: where they are right now is no place on the map. Anything else netmap can't
		// place is left to the usual rules (by subnet, else "Unplaced peers" + a finding)
		if !ClientOS(p.OS) {
			continue
		}
		pb := &overlay.Box{Peer: p.Name}
		if noPing[strings.ToLower(p.Name)] {
			pb.Monitor = &no
		}
		if st, ln := hereNow(p); st != nil {
			pb.Note = "laptop/phone – shown where it is right now (moves to Roaming clients when it leaves)"
			put(st, ln, pb)
			continue
		}
		roaming = append(roaming, pb)
	}
	sort.Slice(roaming, func(i, j int) bool { return strings.ToLower(roaming[i].Peer) < strings.ToLower(roaming[j].Peer) })

	// ---- layout
	top := &overlay.Box{Dir: "row", Children: []*overlay.Box{internet}}
	top.Children = append(top.Children, extra...)
	top.Children = append(top.Children, lone...)
	siteRow := &overlay.Box{Dir: "row"}
	for _, st := range sites {
		if len(st.router) > 0 {
			st.box.Children = append(st.box.Children, &overlay.Box{Dir: "row", Children: st.router})
		}
		st.box.Children = append(st.box.Children, row(st.hosts)...)
		for _, ln := range st.lans {
			ln.box.Children = append(row(ln.hosts), ln.box.Children...)
			if len(ln.box.Children) > 0 {
				st.box.Children = append(st.box.Children, ln.box)
			}
		}
		st.box.Children = append(st.box.Children, st.rest...)
		siteRow.Children = append(siteRow.Children, st.box)
	}
	if len(roaming) > 0 {
		siteRow.Children = append(siteRow.Children, &overlay.Box{ID: "roaming", Label: "Roaming clients", Style: "site", Dir: "row", Children: columnsOf(roaming, 2)})
	}
	o.Map = &overlay.Box{Dir: "column", Gap: 30, Children: []*overlay.Box{top, siteRow}}

	// ---- underlay: everything hangs off the internet (sites through their router)
	for _, st := range sites {
		if len(st.router) > 0 {
			o.Links = append(o.Links, []string{"internet", st.router[0].ID})
		} else {
			o.Links = append(o.Links, []string{"internet", st.box.ID})
		}
	}
	for _, b := range append(append([]*overlay.Box{}, extra...), lone...) {
		o.Links = append(o.Links, []string{"internet", b.ID})
	}

	// ---- references: "box/part", "box :port", site names, names
	chipRe := regexp.MustCompile(`^(.+?)\s+:(\d+)$`)
	ref := func(r string) string {
		r = strings.TrimSpace(r)
		if i := strings.Index(r, "/"); i > 0 {
			return partID(r[:i], r[i+1:])
		}
		if m := chipRe.FindStringSubmatch(r); m != nil {
			return id(m[1]) + "-" + m[2]
		}
		return id(r)
	}
	for i, h := range l.EntryPublic {
		if i == 0 {
			continue
		}
		style := "mesh"
		if i == 1 {
			style = "public"
		}
		o.Services.Entry = append(o.Services.Entry, []string{ref(l.EntryPublic[i-1]), ref(h), style})
	}
	if l.EntryMesh != "" {
		o.Services.MeshEntry = ref(l.EntryMesh)
	}
	for d, h := range l.ServiceHints {
		var then []string
		for _, t := range h.Then {
			then = append(then, ref(t))
		}
		h.Then = then
		var used []string
		for _, u := range h.UsedBy {
			used = append(used, ref(u))
		}
		h.UsedBy = used
		o.Services.Hints[d] = h
	}
	for _, f := range l.Flows {
		of := overlay.Flow{Name: f.Name}
		for _, h := range f.Hops {
			of.Hops = append(of.Hops, []string{ref(h[0]), ref(h[1]), h[2]})
		}
		o.Flows = append(o.Flows, of)
	}
	for i, c := range l.Checks {
		if at := l.CheckAt[i]; at != "" {
			c.Box = ref(at)
		}
		o.Checks = append(o.Checks, c)
	}
	return o
}

// targetPorts counts the distinct ports reverse-proxy services use per target address.
func targetPorts(s *netbird.Snapshot) map[string]int {
	seen := map[string]map[int]bool{}
	for _, sv := range s.Services {
		for _, t := range sv.Targets {
			if t.Host == "" || t.Options.DirectUpstream {
				continue
			}
			p := t.Port
			if p == 0 {
				p = map[string]int{"https": 443, "http": 80}[t.Protocol]
			}
			if seen[t.Host] == nil {
				seen[t.Host] = map[int]bool{}
			}
			seen[t.Host][p] = true
		}
	}
	out := map[string]int{}
	for h, ps := range seen {
		out[h] = len(ps)
	}
	return out
}

// columnsOf stacks boxes in columns of n.
func columnsOf(bs []*overlay.Box, n int) []*overlay.Box {
	var out []*overlay.Box
	for i := 0; i < len(bs); i += n {
		out = append(out, &overlay.Box{Dir: "column", Children: bs[i:min(i+n, len(bs))]})
	}
	return out
}

// ClientOS: laptops and phones (they move between networks), as opposed to servers.
func ClientOS(os string) bool {
	o := strings.ToLower(os)
	for _, k := range []string{"darwin", "mac", "ios", "android", "windows"} {
		if strings.Contains(o, k) {
			return true
		}
	}
	return false
}
