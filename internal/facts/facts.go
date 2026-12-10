// Package facts holds what probes find out about the place they run in, and what the brain learns from
// that. netmap derives with it what an overlay would otherwise have to say: the site routers (the probes'
// default gateway), addresses of VMs without a guest agent (their MAC in the probes' neighbour table), each
// site's public address, and the NetBird management, signal and relay endpoints.
package facts

import (
	"sort"
	"strings"
)

// Report is what a probe tells the brain with every task request.
type Report struct {
	Gateway    string      `json:"gateway,omitempty"`    // default IPv4 gateway
	Neighbours []Neighbour `json:"neighbours,omitempty"` // LAN neighbours the probe has an ARP entry for
	PublicIP   string      `json:"public_ip,omitempty"`  // the address the internet sees it come from
	NetBird    *NetBird    `json:"netbird,omitempty"`    // the NetBird endpoints its client uses
}

// Neighbour is one IPv4 ↔ MAC pair.
type Neighbour struct {
	IP  string `json:"ip"`
	MAC string `json:"mac"`
}

// NetBird endpoints as the NetBird client reports them (`netbird status --json`).
type NetBird struct {
	Management string   `json:"management,omitempty"` // e.g. https://control.example.com:443
	Signal     string   `json:"signal,omitempty"`
	Relays     []string `json:"relays,omitempty"` // rels://relay.example.com:443, stun:…
}

// Empty: nothing in it.
func (n *NetBird) Empty() bool {
	return n == nil || n.Management == "" && n.Signal == "" && len(n.Relays) == 0
}

// Same: equal content.
func (n *NetBird) Same(o *NetBird) bool {
	if n.Empty() || o.Empty() {
		return n.Empty() == o.Empty()
	}
	return n.Management == o.Management && n.Signal == o.Signal && strings.Join(n.Relays, ",") == strings.Join(o.Relays, ",")
}

// Learned is what the brain gathered from all its probes.
type Learned struct {
	// Gateways: site label -> the default gateway its probes share (only when it lies inside the site's range)
	Gateways map[string]string `json:"gateways"`
	// PublicIPs: site label -> the public address its probes come from
	PublicIPs map[string]string `json:"public_ips"`
	// MACs: MAC (lower case) -> IPv4 address it was last seen with
	MACs map[string]string `json:"macs"`
	// NetBird: the endpoints the probes' NetBird clients use (all of them together)
	NetBird NetBird `json:"netbird"`
}

// NormMAC lower-cases a MAC and checks its form (six hex pairs, not all zero).
func NormMAC(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if len(s) != 17 || s == "00:00:00:00:00:00" {
		return ""
	}
	for i, c := range s {
		if i%3 == 2 {
			if c != ':' {
				return ""
			}
		} else if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return ""
		}
	}
	return s
}

// Majority returns the most common value (ties: the smallest), "" for none.
func Majority(vals []string) string {
	count := map[string]int{}
	for _, v := range vals {
		if v != "" {
			count[v]++
		}
	}
	keys := make([]string, 0, len(count))
	for k := range count {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	best := ""
	for _, k := range keys {
		if best == "" || count[k] > count[best] {
			best = k
		}
	}
	return best
}
