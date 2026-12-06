package model

import (
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"github.com/yniverz/netmap/internal/layout"
	"github.com/yniverz/netmap/internal/netbird"
	"github.com/yniverz/netmap/internal/overlay"
	"github.com/yniverz/netmap/internal/proxmox"
)

// ---------------------------------------------------------------------------
// Proxmox: a box with `proxmox: <cluster>` becomes the cluster, read live.

func (b *builder) cluster(name string) *proxmox.Cluster {
	for i := range b.pve {
		if b.pve[i].Name == name {
			return &b.pve[i]
		}
	}
	return nil
}

// extendFor finds the overlay's extend entry for a generated box (by name, VMID or slug).
func (b *builder) extendFor(keys ...string) *overlay.Box {
	for _, k := range keys {
		if e, ok := b.o.Extend[k]; ok && k != "" {
			return e
		}
	}
	return nil
}

// apply merges an extend entry into a generated box.
func apply(x, e *overlay.Box) {
	if e == nil {
		return
	}
	if e.Label != "" {
		x.Label = e.Label
	}
	if e.Sub != "" {
		x.Sub = e.Sub
	}
	if e.Note != "" {
		if x.Note != "" {
			x.Note = e.Note + "\n" + x.Note
		} else {
			x.Note = e.Note
		}
	}
	if e.Kind != "" {
		x.Kind = e.Kind
	}
	if e.Address != "" {
		x.Address = e.Address
	}
	if e.PublicName != "" {
		x.PublicName = e.PublicName
	}
	if e.ProxyCluster != "" {
		x.ProxyCluster = e.ProxyCluster
	}
	if e.Dir != "" {
		x.Dir = e.Dir
	}
	if e.Gap > 0 {
		x.Gap = e.Gap
	}
	if e.W > 0 {
		x.W = e.W
	}
	if e.H > 0 {
		x.H = e.H
	}
	x.Resources = append(x.Resources, e.Resources...)
	x.Endpoints = append(x.Endpoints, e.Endpoints...)
	x.Chips = x.Chips || e.Chips
	x.Hidden = x.Hidden || e.Hidden
	if e.Monitor != nil {
		x.Monitor = e.Monitor
	}
	x.Children = append(x.Children, e.Children...)
}

// peerForGuest finds the NetBird peer running in a guest: same name/hostname, or one of the
// guest's addresses among the peer's local interface addresses.
func (b *builder) peerForGuest(g proxmox.Guest) *netbird.Peer {
	name := strings.ToLower(g.Name)
	for i := range b.s.Peers {
		p := &b.s.Peers[i]
		if b.explicitPeers[p.Name] {
			continue
		}
		if strings.ToLower(p.Name) == name || strings.ToLower(p.Hostname) == name {
			return p
		}
	}
	for _, ip := range g.IPs {
		for i := range b.s.Peers {
			p := &b.s.Peers[i]
			if b.explicitPeers[p.Name] {
				continue
			}
			for _, a := range p.NetworkAddresses {
				if pre, err := netip.ParsePrefix(a.NetIP); err == nil && pre.Addr().String() == ip {
					return p
				}
			}
		}
	}
	return nil
}

func (b *builder) guestBox(cl *proxmox.Cluster, g proxmox.Guest, onNode bool) *overlay.Box {
	kind := "vm"
	if g.Type == "lxc" {
		kind = "ct"
	}
	ref := fmt.Sprintf("%s%d", kind, g.VMID)
	x := &overlay.Box{Label: g.Name}
	ip := ""
	if len(g.IPs) > 0 {
		ip = g.IPs[0]
	}
	parts := []string{}
	if p := b.peerForGuest(g); p != nil {
		x.Peer, x.Label = p.Name, "" // label = peer name (as in NetBird); the guest name is in the note
		parts = append(parts, p.IP)
	} else if ip != "" {
		parts = append(parts, ip)
	}
	parts = append(parts, ref)
	if !onNode {
		parts = append(parts, "on "+g.Node)
	}
	if g.Status != "running" {
		parts = append(parts, g.Status)
		x.Status = g.Status
	}
	x.Sub = strings.Join(parts, " · ")
	x.Address = ip
	ha := "not HA"
	if g.HA != "" {
		ha = "HA " + g.HA
	}
	x.Note = fmt.Sprintf("Proxmox %s %d %q on %s (%s) · %s · %s", g.Type, g.VMID, g.Name, g.Node, cl.Name, g.Status, ha)
	if len(g.IPs) > 1 {
		x.Note += " · " + strings.Join(g.IPs, ", ")
	}
	e := b.extendFor(g.Name, strconv.Itoa(g.VMID), ref)
	apply(x, e)
	if x.Hidden {
		return nil
	}
	if x.Peer == "" && ip == "" && x.Address != "" && (e == nil || e.Sub == "") {
		x.Sub = x.Address + " · " + x.Sub // address from the overlay (e.g. a VM without guest agent)
	}
	if x.Peer != "" {
		x.ID = b.uniqueID(x.Peer)
	} else {
		x.ID = b.uniqueID(g.Name)
	}
	if x.Address == "" && x.Peer == "" {
		x.Kind = firstNonEmpty(x.Kind, "device")
	}
	return x
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}

// columns stacks leaves in columns of n; boxes with children get a column of their own.
func columns(boxes []*overlay.Box, n int) []*overlay.Box {
	var out, cur []*overlay.Box
	flush := func() {
		if len(cur) > 0 {
			out = append(out, &overlay.Box{Dir: "column", Children: cur})
			cur = nil
		}
	}
	var big []*overlay.Box
	for _, x := range boxes {
		if len(x.Children) > 0 {
			big = append(big, x)
			continue
		}
		cur = append(cur, x)
		if len(cur) == n {
			flush()
		}
	}
	flush()
	for _, x := range big {
		out = append(out, &overlay.Box{Dir: "column", Children: []*overlay.Box{x}})
	}
	return out
}

func (b *builder) expandProxmox(x *overlay.Box) *overlay.Box {
	out := *x
	out.Proxmox = ""
	if out.Style == "" {
		out.Style = "host"
	}
	if out.Label == "" {
		out.Label = x.Proxmox
	}
	cl := b.cluster(x.Proxmox)
	if cl == nil || len(cl.Nodes) == 0 {
		msg := "no data"
		if cl != nil && cl.Error != "" {
			msg = cl.Error
		}
		b.warn("warn", fmt.Sprintf("Proxmox %s: %s", x.Proxmox, msg), "", "")
		if out.Sub == "" {
			out.Sub = "no Proxmox data"
		}
		return &out
	}
	if cl.Error != "" {
		b.warn("warn", fmt.Sprintf("Proxmox %s: last read failed, showing data from %s: %s", cl.Name, cl.FetchedAt.Format("2006-01-02 15:04 UTC"), cl.Error), "", "")
	}
	var nodes []*overlay.Box
	nodeBox := map[string]*overlay.Box{}
	for _, n := range cl.Nodes {
		nb := &overlay.Box{Label: n.Name, Sub: n.IP, Style: "host", Address: n.IP,
			Note: fmt.Sprintf("Proxmox node of %s · %s", cl.Name, map[bool]string{true: "online", false: "offline"}[n.Online])}
		if !n.Online {
			nb.Sub += " · offline"
			nb.Status = "offline"
		}
		apply(nb, b.extendFor(n.Name))
		if nb.Hidden {
			continue
		}
		nb.ID = b.uniqueID(n.Name)
		nodes = append(nodes, nb)
		nodeBox[n.Name] = nb
	}
	var ha []*overlay.Box
	nHA := 0
	for _, g := range cl.Guests {
		if g.HA != "" {
			nHA++
			if gb := b.guestBox(cl, g, false); gb != nil {
				ha = append(ha, gb)
			}
			continue
		}
		if nb := nodeBox[g.Node]; nb != nil {
			if gb := b.guestBox(cl, g, true); gb != nil {
				nb.Children = append(nb.Children, gb)
			}
		}
	}
	sub := fmt.Sprintf("Proxmox · %d nodes", len(cl.Nodes))
	if nHA > 0 {
		sub += " · HA"
	}
	if out.Sub == "" {
		out.Sub = sub
	}
	if len(nodes) == 1 && nHA == 0 {
		// a single node (no cluster): the box is the node itself
		n := nodes[0]
		out.ID = firstNonEmpty(x.ID, n.ID)
		out.Label = firstNonEmpty(x.Label, n.Label)
		out.Sub = firstNonEmpty(x.Sub, n.Sub)
		out.Address = firstNonEmpty(x.Address, n.Address)
		out.Note = n.Note
		out.Children = append(n.Children, x.Children...)
		return &out
	}
	out.Children = append([]*overlay.Box{{Dir: "row", Children: nodes}}, out.Children...)
	if len(ha) > 0 {
		out.Children = append(out.Children, &overlay.Box{
			ID: b.uniqueID(cl.Name + "-ha"), Label: "HA guests", Sub: "run on any node", Style: "lan", Dir: "row",
			Note:     "Guests managed by Proxmox HA – drawn in the cluster, not on a node, because HA moves them.",
			Children: columns(ha, 6),
		})
	}
	return &out
}

// ---------------------------------------------------------------------------
// Chips: one small box per port that services or port policies reach on a box with chips: true.

type chipReq struct {
	host  string
	port  int
	names []string
	note  []string
	proto string
}

func shortDomain(d string) string {
	parts := strings.Split(d, ".")
	if len(parts) <= 2 {
		return d
	}
	return parts[0]
}

func (b *builder) chips() {
	if len(b.chipBoxes) == 0 {
		return
	}
	reqs := map[string]map[string]*chipReq{} // node -> host:port -> req
	nodeFor := func(host string) string {
		if n, ok := b.endpoint[host]; ok {
			return n
		}
		if n, ok := b.addrNode[host]; ok {
			return n
		}
		return ""
	}
	add := func(node, host string, port int, name, note, proto string) {
		if _, ok := b.chipBoxes[node]; !ok || port == 0 {
			return
		}
		key := host + ":" + strconv.Itoa(port)
		if _, ok := b.endpoint[key]; ok {
			return // an explicit endpoint already covers it
		}
		if reqs[node] == nil {
			reqs[node] = map[string]*chipReq{}
		}
		r := reqs[node][key]
		if r == nil {
			r = &chipReq{host: host, port: port, proto: proto}
			reqs[node][key] = r
		}
		r.names = appendUnique(r.names, name)
		r.note = appendUnique(r.note, note)
	}
	for _, s := range b.s.Services {
		for _, t := range s.Targets {
			if t.Options.DirectUpstream || t.Host == "" {
				continue
			}
			port := t.Port
			if port == 0 {
				port = map[string]int{"https": 443, "http": 80}[t.Protocol]
			}
			add(nodeFor(t.Host), t.Host, port, shortDomain(s.Domain), s.Domain, "")
		}
	}
	for _, p := range b.s.Policies {
		if !p.Enabled {
			continue
		}
		for _, r := range p.Rules {
			if !r.Enabled || len(r.Ports) == 0 {
				continue
			}
			var hosts []string
			if dr := r.DestinationResource; dr != nil && b.resByID[dr.ID] != nil {
				hosts = append(hosts, normAddr(b.resByID[dr.ID].Address))
			}
			for _, d := range r.Destinations {
				for _, mn := range b.m.Networks {
					for _, res := range mn.Resources {
						for _, g := range res.Groups {
							if g == d.Name {
								hosts = append(hosts, normAddr(res.Address))
							}
						}
					}
				}
			}
			for _, h := range hosts {
				if _, err := netip.ParseAddr(h); err != nil {
					continue // subnets: no single box
				}
				for _, ps := range r.Ports {
					if port, err := strconv.Atoi(ps); err == nil {
						add(nodeFor(h), h, port, r.Protocol, "policy "+p.Name, r.Protocol)
					}
				}
			}
		}
	}
	nodeIDs := make([]string, 0, len(reqs))
	for n := range reqs {
		nodeIDs = append(nodeIDs, n)
	}
	sort.Strings(nodeIDs)
	for _, nid := range nodeIDs {
		keys := make([]string, 0, len(reqs[nid]))
		for k := range reqs[nid] {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool { return reqs[nid][keys[i]].port < reqs[nid][keys[j]].port })
		var leaves []*layout.Item
		for _, k := range keys {
			r := reqs[nid][k]
			sort.Strings(r.names)
			label := r.names[0]
			if len(r.names) > 1 {
				label += fmt.Sprintf(" +%d", len(r.names)-1)
			}
			label += " :" + strconv.Itoa(r.port)
			id := b.uniqueID(nid + "-" + strconv.Itoa(r.port))
			n := &Node{ID: id, Kind: "service", Label: label, Note: strings.Join(r.note, "\n"), In: nid}
			if r.proto != "udp" { // a TCP check can't test a UDP port
				n.Endpoint = k
			}
			b.nodes[id] = n
			b.m.Nodes = append(b.m.Nodes, n)
			b.endpoint[k] = id
			w, h := leafSize(n)
			it := &layout.Item{ID: id, Leaf: true, MinW: w, MinH: h}
			b.items[id] = it
			leaves = append(leaves, it)
		}
		parent := b.items[nid]
		pn := b.nodes[nid]
		if parent.Leaf {
			parent.Leaf, parent.Titled, parent.Dir = false, true, "row"
			parent.MinH = 0
			if pn != nil {
				pn.Layout = "top"
			}
		}
		row := &layout.Item{ID: b.uniqueID("_chips"), Dir: "row", Plain: true}
		b.m.Containers = append(b.m.Containers, Container{ID: row.ID, Kind: "plain", In: nid})
		for i := 0; i < len(leaves); i += 6 {
			end := min(i+6, len(leaves))
			col := &layout.Item{ID: b.uniqueID("_col"), Dir: "column", Plain: true, Children: leaves[i:end]}
			b.m.Containers = append(b.m.Containers, Container{ID: col.ID, Kind: "plain", In: row.ID})
			for _, l := range leaves[i:end] {
				b.nodes[l.ID].In = col.ID
			}
			row.Children = append(row.Children, col)
		}
		parent.Children = append(parent.Children, row)
	}
}
