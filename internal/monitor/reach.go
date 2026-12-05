package monitor

import (
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/yniverz/netmap/internal/model"
)

// Whether netmap itself can open a TCP connection to a backend, decided from what it knows: its own network
// interfaces and – when netmap runs on a NetBird peer – the NetBird policies and networks. A backend it
// can't reach isn't checked directly (that would only report "down" for a path that is closed on purpose);
// the service's end-to-end check covers it.

// interfaceAddrs lists the machine's addresses with their prefix length (a variable for tests).
var interfaceAddrs = func() []netip.Prefix {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	var out []netip.Prefix
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			out = append(out, p)
		}
	}
	return out
}

type reacher struct {
	md    *model.Model
	self  *model.Node    // netmap's own NetBird peer (nil: netmap isn't one, or it can't tell)
	local []netip.Prefix // directly attached networks, without the mesh
}

func newReacher(md *model.Model) *reacher {
	r := &reacher{md: md}
	addrs := interfaceAddrs()
	for _, n := range md.Nodes {
		if n.Kind != "peer" || n.IP == "" {
			continue
		}
		ip, err := netip.ParseAddr(n.IP)
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if a.Addr() == ip {
				r.self = n
			}
		}
	}
	for _, a := range addrs {
		ip := a.Addr()
		if ip.IsLoopback() || ip.IsLinkLocalUnicast() || !ip.Is4() {
			continue
		}
		if r.self != nil && r.self.IP == ip.String() {
			continue // the mesh: peers there need a policy
		}
		r.local = append(r.local, a.Masked())
	}
	return r
}

// tcp says whether netmap can reach host:port; known=false when it can't tell (netmap is no NetBird peer
// and the address isn't local) – the caller then falls back to NETMAP_LOCAL_NETS.
func (r *reacher) tcp(host string, port int) (ok, known bool, why string) {
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return true, true, "" // a name: resolved when checked (public or local DNS)
	}
	if !ip.IsPrivate() && !netip.MustParsePrefix("100.64.0.0/10").Contains(ip) && !ip.IsLoopback() {
		return true, true, "" // public
	}
	for _, p := range r.local {
		if p.Contains(ip) {
			return true, true, ""
		}
	}
	if r.self == nil {
		return false, false, ""
	}
	// through NetBird: to a peer with that address, or to resources that contain it
	var peer *model.Node
	for _, n := range r.md.Nodes {
		if n.Kind == "peer" && n.IP == host {
			peer = n
		}
	}
	var res []model.Resource
	for _, nw := range r.md.Networks {
		for _, x := range nw.Resources {
			if !x.Enabled {
				continue
			}
			a := x.Address
			if !strings.Contains(a, "/") {
				a += "/32"
			}
			if p, err := netip.ParsePrefix(a); err == nil && p.Contains(ip) {
				res = append(res, x)
			}
		}
	}
	if peer == nil && len(res) == 0 {
		return false, true, "no NetBird route from netmap to " + host
	}
	selfIn := func(groups, peers []string) bool {
		return slices.Contains(peers, r.self.ID) || anyIn(groups, r.self.Groups)
	}
	for _, p := range r.md.Policies {
		if !p.Enabled {
			continue
		}
		for _, rule := range p.Rules {
			if !rule.Enabled || rule.Action != "accept" || (rule.Proto != "all" && rule.Proto != "tcp") || !portIn(rule.Ports, port) {
				continue
			}
			if peer != nil {
				if selfIn(rule.Src, rule.SrcPeers) && (slices.Contains(rule.DstPeers, peer.ID) || anyIn(rule.Dst, peer.Groups)) {
					return true, true, ""
				}
				if rule.Bidirectional && selfIn(rule.Dst, rule.DstPeers) && (slices.Contains(rule.SrcPeers, peer.ID) || anyIn(rule.Src, peer.Groups)) {
					return true, true, ""
				}
			}
			if selfIn(rule.Src, rule.SrcPeers) {
				for _, x := range res {
					if slices.Contains(rule.DstRes, x.ID) || anyIn(rule.Dst, x.Groups) {
						return true, true, ""
					}
				}
			}
		}
	}
	return false, true, "no NetBird policy lets netmap reach " + host + " on TCP " + strconv.Itoa(port)
}

func anyIn(a, b []string) bool {
	for _, x := range a {
		if slices.Contains(b, x) {
			return true
		}
	}
	return false
}

// portIn: "" = all ports; otherwise "80, 443" or ranges "8000-8100".
func portIn(ports string, port int) bool {
	if strings.TrimSpace(ports) == "" {
		return true
	}
	for _, f := range strings.Split(ports, ",") {
		f = strings.TrimSpace(f)
		lo, hi, isRange := strings.Cut(f, "-")
		a, err1 := strconv.Atoi(strings.TrimSpace(lo))
		if err1 != nil {
			continue
		}
		b := a
		if isRange {
			if v, err := strconv.Atoi(strings.TrimSpace(hi)); err == nil {
				b = v
			}
		}
		if port >= a && port <= b {
			return true
		}
	}
	return false
}
