package checks

import (
	"context"
	"encoding/binary"
	"math/rand/v2"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
)

// Trace is the kind name of a traceroute check.
const Trace = "trace"

// Hop is one router on the way (IP empty = no answer).
type Hop struct {
	TTL  int     `json:"ttl"`
	IP   string  `json:"ip,omitempty"`
	Name string  `json:"name,omitempty"`
	RTT  float64 `json:"rtt,omitempty"` // ms
	// Unreachable: this hop answered "destination unreachable" – the path ends here
	Unreachable bool `json:"unreachable,omitempty"`
}

// Route is the result of one traceroute.
type Route struct {
	Check   string    `json:"check"`
	Runner  string    `json:"runner"`
	Time    time.Time `json:"time"`
	Target  string    `json:"target"`
	Reached bool      `json:"reached"`
	Hops    []Hop     `json:"hops"`
	Error   string    `json:"error,omitempty"`
}

var (
	nameMu    sync.Mutex
	nameCache = map[string]struct {
		name string
		at   time.Time
	}{}
)

func reverseName(ctx context.Context, ip string) string {
	nameMu.Lock()
	if c, ok := nameCache[ip]; ok && time.Since(c.at) < time.Hour {
		nameMu.Unlock()
		return c.name
	}
	nameMu.Unlock()
	cctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	name := ""
	if names, err := net.DefaultResolver.LookupAddr(cctx, ip); err == nil && len(names) > 0 {
		name = strings.TrimSuffix(names[0], ".")
	}
	nameMu.Lock()
	nameCache[ip] = struct {
		name string
		at   time.Time
	}{name, time.Now()}
	nameMu.Unlock()
	return name
}

// unprivTrace is the Linux error-queue tracer (trace_linux.go); nil elsewhere.
var unprivTrace func(ctx context.Context, dst net.IP, maxHops, base int) (map[int]Hop, error)

// unprivTrace6 is its IPv6 counterpart (trace_linux.go); nil elsewhere.
var unprivTrace6 func(ctx context.Context, dst net.IP, maxHops, base int) (map[int]Hop, error)

// RunTrace sends one ICMP echo per TTL (all at once) and collects "time exceeded" answers.
// Needs a raw ICMP socket (CAP_NET_RAW) on Linux; elsewhere it tries an unprivileged one.
func RunTrace(ctx context.Context, s Spec) Route {
	rt := Route{Check: s.ID, Time: time.Now().UTC(), Target: s.Target}
	maxHops := s.Count
	if maxHops <= 0 || maxHops > 30 {
		maxHops = 20
	}
	if ip := net.ParseIP(s.Target); ip != nil && ip.To4() == nil {
		// IPv6 (e.g. a NetBird peer's public endpoint): unprivileged ICMPv6 tracer
		if unprivTrace6 == nil {
			rt.Error = "IPv6 traceroute is only implemented on Linux"
			return rt
		}
		got, err := unprivTrace6(ctx, ip, maxHops, rand.IntN(0x8000))
		if err != nil {
			rt.Error = err.Error()
		}
		return finishRoute(ctx, rt, got, ip, maxHops)
	}
	dst, err := resolve4(ctx, s.Target)
	if err != nil {
		rt.Error = err.Error()
		return rt
	}
	raw := true
	conn, err := icmp.ListenPacket("ip4:icmp", "0.0.0.0")
	if err != nil && unprivTrace != nil {
		base := rand.IntN(0x8000)
		got, err := unprivTrace(ctx, dst, maxHops, base)
		if err != nil {
			rt.Error = err.Error()
		}
		return finishRoute(ctx, rt, got, dst, maxHops)
	}
	if err != nil {
		raw = false
		conn, err = icmp.ListenPacket("udp4", "0.0.0.0")
		if err != nil {
			rt.Error = "no ICMP socket: " + err.Error()
			return rt
		}
	}
	defer conn.Close()
	var addr net.Addr = &net.IPAddr{IP: dst}
	if !raw {
		addr = &net.UDPAddr{IP: dst}
	}
	pc := conn.IPv4PacketConn()
	id := os.Getpid() & 0xffff
	base := rand.IntN(0x8000)
	sent := make([]time.Time, maxHops+1)
	got := map[int]Hop{}
	var mu sync.Mutex
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 1500)
		for {
			n, from, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			now := time.Now()
			m, err := icmp.ParseMessage(1, buf[:n])
			if err != nil {
				continue
			}
			var seq int
			unreach := false
			switch body := m.Body.(type) {
			case *icmp.Echo:
				if m.Type != ipv4.ICMPTypeEchoReply {
					continue
				}
				seq = body.Seq
			case *icmp.TimeExceeded, *icmp.DstUnreach:
				// the original IP header + the first 8 bytes of our echo request
				var d []byte
				if te, ok := body.(*icmp.TimeExceeded); ok {
					d = te.Data
				} else {
					d, unreach = body.(*icmp.DstUnreach).Data, true
				}
				if len(d) < 20 {
					continue
				}
				hl := int(d[0]&0x0f) * 4
				if len(d) < hl+8 || d[hl] != byte(ipv4.ICMPTypeEcho) {
					continue
				}
				if raw && int(binary.BigEndian.Uint16(d[hl+4:])) != id {
					continue
				}
				seq = int(binary.BigEndian.Uint16(d[hl+6:]))
			default:
				continue
			}
			ttl := (seq - base) & 0xffff
			if ttl < 1 || ttl > maxHops {
				continue
			}
			ip := from.String()
			if h, _, err := net.SplitHostPort(ip); err == nil {
				ip = h
			}
			mu.Lock()
			if _, dup := got[ttl]; !dup {
				got[ttl] = Hop{TTL: ttl, IP: ip, RTT: float64(now.Sub(sent[ttl]).Microseconds()) / 1000, Unreachable: unreach}
			}
			mu.Unlock()
		}
	}()
	for ttl := 1; ttl <= maxHops; ttl++ {
		if err := pc.SetTTL(ttl); err != nil {
			rt.Error = "setting TTL: " + err.Error()
			break
		}
		msg := icmp.Message{Type: ipv4.ICMPTypeEcho, Body: &icmp.Echo{ID: id, Seq: (base + ttl) & 0xffff, Data: []byte("netmap-trace")}}
		b, _ := msg.Marshal(nil)
		mu.Lock()
		sent[ttl] = time.Now()
		mu.Unlock()
		conn.WriteTo(b, addr)
		time.Sleep(20 * time.Millisecond)
	}
	conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	<-done
	mu.Lock()
	defer mu.Unlock()
	rt = finishRoute(ctx, rt, got, dst, maxHops)
	if len(rt.Hops) == 0 && rt.Error == "" && !raw {
		rt.Error = "no answers (unprivileged socket)"
	}
	return rt
}

// finishRoute orders the answers by TTL, cuts at the destination (or the silent tail) and adds names.
func finishRoute(ctx context.Context, rt Route, got map[int]Hop, dst net.IP, maxHops int) Route {
	last := maxHops
	for ttl := 1; ttl <= maxHops; ttl++ {
		if h, ok := got[ttl]; ok && h.IP == dst.String() {
			last, rt.Reached = ttl, true
			break
		}
	}
	if !rt.Reached {
		for last > 0 {
			if _, ok := got[last]; ok {
				break
			}
			last--
		}
	}
	for ttl := 1; ttl <= last; ttl++ {
		h, ok := got[ttl]
		if !ok {
			h = Hop{TTL: ttl}
		}
		rt.Hops = append(rt.Hops, h)
	}
	rt.Normalize()
	for i := range rt.Hops {
		if rt.Hops[i].IP != "" {
			rt.Hops[i].Name = reverseName(ctx, rt.Hops[i].IP)
		}
	}
	if len(rt.Hops) == 0 && rt.Error == "" {
		rt.Error = "no answers"
	}
	return rt
}

// Normalize ends the path where it really ends: at the first hop that answered "destination unreachable",
// or before a hop that repeats an earlier one (an unreachable target makes the local host or the last
// router answer for every TTL – seen with an offline NetBird peer: 20 × the own address). It reports
// whether hops were cut off.
func (r *Route) Normalize() bool {
	seen := map[string]bool{}
	for i, h := range r.Hops {
		if h.IP != "" && seen[h.IP] && !(r.Reached && i == len(r.Hops)-1) {
			r.Hops = r.Hops[:i]
			r.Reached = false
			if r.Error == "" {
				r.Error = "no further hops"
			}
			return true
		}
		seen[h.IP] = h.IP != ""
		if h.Unreachable {
			cut := i < len(r.Hops)-1
			r.Hops = r.Hops[:i+1]
			if h.IP != r.Target {
				r.Reached = false
				if r.Error == "" {
					r.Error = "unreachable after hop " + strconv.Itoa(h.TTL)
				}
			}
			return cut || !r.Reached
		}
	}
	return false
}

// Signature is the route's identity for change detection: the answering hops in order.
func (r Route) Signature() string {
	var parts []string
	for _, h := range r.Hops {
		if h.IP != "" {
			parts = append(parts, h.IP)
		}
	}
	return strings.Join(parts, " ")
}

// SameRoute compares two routes, treating silent hops ("*") as wildcards.
func SameRoute(a, b Route) bool {
	if a.Reached != b.Reached {
		return false
	}
	n := max(len(a.Hops), len(b.Hops))
	if n == 0 {
		return true
	}
	if len(a.Hops) != len(b.Hops) && a.Reached {
		return false
	}
	for i := 0; i < min(len(a.Hops), len(b.Hops)); i++ {
		if a.Hops[i].IP != "" && b.Hops[i].IP != "" && a.Hops[i].IP != b.Hops[i].IP {
			return false
		}
	}
	return true
}

// SortHops keeps hops in TTL order (helper for callers that merge).
func SortHops(h []Hop) { sort.Slice(h, func(i, j int) bool { return h[i].TTL < h[j].TTL }) }
