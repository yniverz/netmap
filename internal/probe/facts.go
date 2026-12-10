package probe

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/yniverz/netmap/internal/facts"
)

// Gatherer finds out the facts a probe reports with every task request. Everything is best effort: what it
// can't read is left out.
type Gatherer struct {
	// NetBirdStatus: a file holding `netbird status --json` (or the part of it with management, signal and
	// relays). The NetBird daemon tells only root the endpoints, so a small root job writes this file.
	NetBirdStatus string
	// TraceURL answers with "ip=<address>" (Cloudflare's trace page by default)
	TraceURL string

	mu      sync.Mutex
	pub     string
	pubAt   time.Time
	sweepAt time.Time
	client  *http.Client
}

// Report gathers the current facts. lan: the probe's own LAN addresses (for the neighbour sweep).
func (g *Gatherer) Report(ctx context.Context, lan []string) *facts.Report {
	r := &facts.Report{Gateway: defaultGateway(), Neighbours: neighbours(), NetBird: g.netbird()}
	g.mu.Lock()
	if time.Since(g.sweepAt) > 15*time.Minute {
		g.sweepAt = time.Now()
		go sweep(lan)
	}
	if time.Since(g.pubAt) > 10*time.Minute {
		g.pubAt = time.Now()
		go g.fetchPublic(ctx)
	}
	r.PublicIP = g.pub
	g.mu.Unlock()
	if r.Gateway == "" && len(r.Neighbours) == 0 && r.PublicIP == "" && r.NetBird == nil {
		return nil
	}
	return r
}

func (g *Gatherer) fetchPublic(ctx context.Context) {
	u := g.TraceURL
	if u == "" {
		u = "https://1.1.1.1/cdn-cgi/trace"
	}
	if g.client == nil {
		g.client = &http.Client{Timeout: 8 * time.Second}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return
	}
	resp, err := g.client.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	for _, line := range strings.Split(string(body), "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "ip="); ok {
			if a, err := netip.ParseAddr(v); err == nil && a.Is4() && !a.IsPrivate() {
				g.mu.Lock()
				g.pub = a.String()
				g.mu.Unlock()
			}
		}
	}
}

func (g *Gatherer) netbird() *facts.NetBird {
	path := g.NetBirdStatus
	if path == "" {
		path = "/run/netmap-probe/netbird.json"
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	return ParseNetBirdStatus(raw)
}

// ParseNetBirdStatus reads the endpoints from `netbird status --json`.
func ParseNetBirdStatus(raw []byte) *facts.NetBird {
	var st struct {
		Management struct {
			URL string `json:"url"`
		} `json:"management"`
		Signal struct {
			URL string `json:"url"`
		} `json:"signal"`
		Relays struct {
			Details []struct {
				URI string `json:"uri"`
			} `json:"details"`
		} `json:"relays"`
	}
	if json.Unmarshal(raw, &st) != nil {
		return nil
	}
	n := &facts.NetBird{Management: st.Management.URL, Signal: st.Signal.URL}
	for _, d := range st.Relays.Details {
		if d.URI != "" {
			n.Relays = append(n.Relays, d.URI)
		}
	}
	if n.Empty() {
		return nil
	}
	return n
}

// defaultGateway reads the IPv4 default route (Linux).
func defaultGateway() string {
	f, err := os.Open("/proc/net/route")
	if err != nil {
		return ""
	}
	defer f.Close()
	return parseRoute(f)
}

func parseRoute(r io.Reader) string {
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 8 || f[1] != "00000000" || f[7] != "00000000" {
			continue
		}
		b, err := hex.DecodeString(f[2])
		if err != nil || len(b) != 4 {
			continue
		}
		// /proc/net/route prints the network-order address as a host-order number (little endian everywhere we run)
		v := binary.LittleEndian.Uint32(b)
		if v == 0 {
			continue
		}
		var ip4 [4]byte
		binary.BigEndian.PutUint32(ip4[:], v)
		return netip.AddrFrom4(ip4).String()
	}
	return ""
}

// neighbours reads the complete IPv4 neighbour entries with a private address (Linux).
func neighbours() []facts.Neighbour {
	f, err := os.Open("/proc/net/arp")
	if err != nil {
		return nil
	}
	defer f.Close()
	return parseARP(f)
}

func parseARP(r io.Reader) []facts.Neighbour {
	var out []facts.Neighbour
	seen := map[string]bool{}
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 4 || f[2] != "0x2" && f[2] != "0x6" {
			continue
		}
		a, err := netip.ParseAddr(f[0])
		mac := facts.NormMAC(f[3])
		if err != nil || !a.Is4() || !a.IsPrivate() || mac == "" || seen[f[0]] {
			continue
		}
		seen[f[0]] = true
		out = append(out, facts.Neighbour{IP: a.String(), MAC: mac})
	}
	return out
}

// sweep sends one tiny UDP datagram (discard port) to every address of the probe's own LAN subnets (/22 or
// smaller), so the kernel learns their MACs – hosts the probe never talks to show up in the neighbour table.
func sweep(lan []string) {
	ifs, _ := net.Interfaces()
	for _, ifc := range ifs {
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			pfx, err := netip.ParsePrefix(a.String())
			if err != nil || !pfx.Addr().Is4() || pfx.Bits() < 22 || pfx.Bits() > 30 {
				continue
			}
			own := false
			for _, l := range lan {
				own = own || l == pfx.Addr().String()
			}
			if !own {
				continue
			}
			p := pfx.Masked()
			for ip := p.Addr().Next(); p.Contains(ip); ip = ip.Next() {
				if ip == pfx.Addr() || !p.Contains(ip.Next()) { // itself, broadcast
					continue
				}
				if c, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, 9))); err == nil {
					c.Write([]byte{0})
					c.Close()
				}
				time.Sleep(3 * time.Millisecond)
			}
		}
	}
}
