// Package checks runs single measurements: ICMP ping bursts (SmokePing style), TCP connects and
// HTTP(S) requests. It needs no root: ping uses unprivileged ICMP sockets (Linux: the process's
// group must be in net.ipv4.ping_group_range, or it needs CAP_NET_RAW).
package checks

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/http"
	"os"
	"sort"
	"strconv"
	"sync"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
)

// Kinds of checks.
const (
	Ping = "ping"
	TCP  = "tcp"
	HTTP = "http"
	// Backend requests a reverse-proxy service's target directly, the way the proxy would (Host header of the
	// public domain, certificate not verified – backends often use self-signed ones). Up = any answer below 500.
	Backend = "backend"
	// DNS looks a name up (through the public resolvers when set, see SetDNS) and is up when one of its
	// addresses is in Expect – e.g. a dynamic DNS name that should point at a site's current public address.
	DNS = "dns"
)

// Spec says what to measure.
type Spec struct {
	ID       string   `json:"id"`
	Kind     string   `json:"kind"`
	Target   string   `json:"target"`         // host or IP (ping, tcp), URL (http)
	Port     int      `json:"port,omitempty"` // tcp
	Host     string   `json:"host,omitempty"` // backend: Host header to send
	Count    int      `json:"count,omitempty"`
	Interval int      `json:"interval"`         // seconds
	Expect   []string `json:"expect,omitempty"` // dns: the addresses the name should point at
	// Hold (tcp, seconds): after connecting, keep the connection open this long – up when it is still open (or the
	// other side sent something), down when the other side closes it first. For relays that accept first and
	// connect onward afterwards (a reverse proxy's L4 port closes the client when it can't reach the backend).
	Hold int `json:"hold,omitempty"`
	// Slot (probes only): run when unix time % Interval == Slot-1 – a mirror probe runs half an interval
	// after the server, so two ping bursts never hit a target at once. 0 = any time.
	Slot int `json:"slot,omitempty"`
}

// Result is one measurement. Times are milliseconds.
type Result struct {
	Check      string    `json:"check"`
	Runner     string    `json:"runner"`
	Time       time.Time `json:"time"`
	Sent       int       `json:"sent"`
	Received   int       `json:"received"`
	Min        float64   `json:"min"`
	Med        float64   `json:"med"`
	Max        float64   `json:"max"`
	Loss       float64   `json:"loss"`
	Status     int       `json:"status,omitempty"`
	CertExpiry time.Time `json:"cert_expiry,omitzero"`
	Error      string    `json:"error,omitempty"`
}

// Run executes one measurement.
func Run(ctx context.Context, s Spec) Result {
	r := Result{Check: s.ID, Time: time.Now().UTC()}
	var rtts []time.Duration
	var err error
	switch s.Kind {
	case Ping:
		n := s.Count
		if n <= 0 {
			n = 5
		}
		r.Sent = n
		rtts, err = ping(ctx, s.Target, n)
	case TCP:
		n := s.Count
		if n <= 0 {
			n = 3
		}
		r.Sent = n
		rtts, err = tcp(ctx, s.Target, s.Port, n, time.Duration(s.Hold)*time.Second)
	case HTTP:
		r.Sent = 1
		var d time.Duration
		d, r.Status, r.CertExpiry, err = httpCheck(ctx, s.Target)
		if err == nil {
			rtts = []time.Duration{d}
		}
	case Backend:
		r.Sent = 1
		var d time.Duration
		d, r.Status, err = backendCheck(ctx, s.Target, s.Host)
		if err == nil {
			rtts = []time.Duration{d}
		}
	case DNS:
		r.Sent = 1
		var d time.Duration
		d, err = dnsCheck(ctx, s.Target, s.Expect)
		if err == nil {
			rtts = []time.Duration{d}
		}
	default:
		err = fmt.Errorf("unknown check kind %q", s.Kind)
	}
	r.Received = len(rtts)
	if r.Sent > 0 {
		r.Loss = float64(r.Sent-r.Received) / float64(r.Sent)
	}
	if len(rtts) > 0 {
		sort.Slice(rtts, func(i, j int) bool { return rtts[i] < rtts[j] })
		ms := func(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }
		r.Min, r.Max = ms(rtts[0]), ms(rtts[len(rtts)-1])
		if len(rtts)%2 == 1 {
			r.Med = ms(rtts[len(rtts)/2])
		} else {
			r.Med = (ms(rtts[len(rtts)/2-1]) + ms(rtts[len(rtts)/2])) / 2
		}
	}
	if err != nil {
		r.Error = err.Error()
		if r.Received == 0 {
			r.Loss = 1
		}
	}
	return r
}

func resolve4(ctx context.Context, host string) (net.IP, error) {
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			return v4, nil
		}
		return nil, errors.New("IPv6 is not supported yet")
	}
	ips, err := lookup4(ctx, host)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("%s has no IPv4 address", host)
	}
	return ips[0], nil
}

// echoSpacing is the time between a burst's echo requests. One per second, like SmokePing's fping: many
// routers answer pings to their own address only about once a second (shared by everyone pinging them),
// so a faster burst shows "packet loss" that isn't there.
const echoSpacing = time.Second

// ping sends n echo requests echoSpacing apart and collects the replies (1 s timeout after the last).
// kernelPing is the Linux pinger with kernel receive timestamps (ping_linux.go); nil elsewhere.
var kernelPing func(ctx context.Context, dst net.IP, n int) ([]time.Duration, error)

var errNoKernelPing = errors.New("no timestamped ICMP socket")

func finishPing(rtts []time.Duration, lastErr error) ([]time.Duration, error) {
	if len(rtts) == 0 && lastErr != nil {
		return nil, lastErr
	}
	if len(rtts) == 0 {
		return nil, errors.New("no reply")
	}
	return rtts, nil
}

func ping(ctx context.Context, host string, n int) ([]time.Duration, error) {
	dst, err := resolve4(ctx, host)
	if err != nil {
		return nil, err
	}
	if kernelPing != nil {
		if rtts, err := kernelPing(ctx, dst, n); !errors.Is(err, errNoKernelPing) {
			return rtts, err
		}
	}
	conn, err := icmp.ListenPacket("udp4", "0.0.0.0") // unprivileged ICMP socket
	var addr net.Addr = &net.UDPAddr{IP: dst}
	if err != nil {
		var err2 error
		conn, err2 = icmp.ListenPacket("ip4:icmp", "0.0.0.0") // needs CAP_NET_RAW
		if err2 != nil {
			return nil, fmt.Errorf("no ICMP socket (%v; %v) – allow it with net.ipv4.ping_group_range", err, err2)
		}
		addr = &net.IPAddr{IP: dst}
	}
	defer conn.Close()
	id := os.Getpid() & 0xffff // the kernel replaces it for unprivileged sockets; we match on seq
	base := rand.IntN(0x8000)
	var mu sync.Mutex // sent is shared by the sender and the reader goroutine
	sent := make(map[int]time.Time, n)
	var rtts []time.Duration
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 1500)
		for {
			mu.Lock()
			got := len(rtts)
			mu.Unlock()
			if got >= n {
				return
			}
			_, from, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			now := time.Now()
			m, err := icmp.ParseMessage(1, buf)
			if err != nil || m.Type != ipv4.ICMPTypeEchoReply {
				continue
			}
			e, ok := m.Body.(*icmp.Echo)
			if !ok {
				continue
			}
			if fh, _, _ := net.SplitHostPort(from.String()); fh != "" && fh != dst.String() {
				continue
			} else if fh == "" && from.String() != dst.String() {
				continue
			}
			mu.Lock()
			if t, ok := sent[e.Seq]; ok {
				rtts = append(rtts, now.Sub(t))
				delete(sent, e.Seq)
			}
			mu.Unlock()
		}
	}()
	var lastErr error
	for i := 0; i < n; i++ {
		if ctx.Err() != nil {
			break
		}
		seq := (base + i) & 0xffff
		msg := icmp.Message{Type: ipv4.ICMPTypeEcho, Body: &icmp.Echo{ID: id, Seq: seq, Data: []byte("netmap-ping-0123456789abcdef")}}
		b, _ := msg.Marshal(nil)
		mu.Lock()
		sent[seq] = time.Now()
		mu.Unlock()
		if _, err := conn.WriteTo(b, addr); err != nil {
			lastErr = err
		}
		if i < n-1 {
			time.Sleep(echoSpacing)
		}
	}
	conn.SetReadDeadline(time.Now().Add(time.Second))
	<-done
	return finishPing(rtts, lastErr)
}

func tcp(ctx context.Context, host string, port, n int, hold time.Duration) ([]time.Duration, error) {
	if port <= 0 {
		return nil, errors.New("tcp check needs a port")
	}
	var rtts []time.Duration
	var lastErr error

	addr := net.JoinHostPort(host, strconv.Itoa(port))
	for i := 0; i < n; i++ {
		var lt lookupTimer
		start := time.Now()
		c, err := dial(withLookupTimer(ctx, &lt), "tcp4", addr, 3*time.Second)
		if err != nil {
			lastErr = err
			continue
		}
		d := time.Since(start) - lt.d // the connection only, not the name lookup
		if hold > 0 {
			if err := holdOpen(ctx, c, hold); err != nil {
				c.Close()
				lastErr = err
				continue
			}
		}
		rtts = append(rtts, d)
		c.Close()
		time.Sleep(100 * time.Millisecond)
	}
	if len(rtts) == 0 {
		return nil, lastErr
	}
	return rtts, nil
}

// holdOpen waits up to hold for the other side to close the connection: nil when it stays open or sends data.
func holdOpen(ctx context.Context, c net.Conn, hold time.Duration) error {
	start := time.Now()
	dl := start.Add(hold)
	if d, ok := ctx.Deadline(); ok && d.Before(dl) {
		dl = d
	}
	c.SetReadDeadline(dl)
	var b [1]byte
	n, err := c.Read(b[:])
	var ne net.Error
	switch {
	case n > 0:
		return nil // the far end spoke first (a banner): connected through
	case errors.As(err, &ne) && ne.Timeout():
		return nil // still open
	case err == nil:
		return nil
	}
	return fmt.Errorf("closed by the other side after %s (expected it to stay open %s)", time.Since(start).Round(time.Millisecond), hold)
}

var httpClient = &http.Client{
	Timeout:       10 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	Transport: &http.Transport{
		TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS12},
		DisableKeepAlives: true,
		Proxy:             nil,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dial(ctx, "tcp4", addr, 5*time.Second) // names resolved like the other checks (see dns.go)
		},
	},
}

// httpCheck requests the URL once (no redirects followed). Up = a response below 500.
func httpCheck(ctx context.Context, url string) (time.Duration, int, time.Time, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, 0, time.Time{}, err
	}
	req.Header.Set("User-Agent", "netmap-check")
	var lt lookupTimer
	req = req.WithContext(withLookupTimer(req.Context(), &lt))
	start := time.Now()
	resp, err := httpClient.Do(req)
	if err != nil {
		return 0, 0, time.Time{}, err
	}
	d := time.Since(start) - lt.d // without the name lookup
	resp.Body.Close()
	var exp time.Time
	if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		exp = resp.TLS.PeerCertificates[0].NotAfter
	}
	if resp.StatusCode >= 500 {
		return d, resp.StatusCode, exp, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return d, resp.StatusCode, exp, nil
}

var backendClient = &http.Client{
	Timeout:       10 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	Transport: &http.Transport{
		// the backend's own certificate isn't what this measures (the public one is checked end to end)
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true}, //nolint:gosec
		DisableKeepAlives: true,
		Proxy:             nil,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dial(ctx, "tcp4", addr, 5*time.Second)
		},
	},
}

// backendCheck requests a service backend directly. Without the secrets the proxy may add (custom
// headers, the user's identity) the app often answers 401/403/404 – that still proves it answers.
func backendCheck(ctx context.Context, url, host string) (time.Duration, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, 0, err
	}
	if host != "" {
		req.Host = host
	}
	req.Header.Set("User-Agent", "netmap-check")
	var lt lookupTimer
	req = req.WithContext(withLookupTimer(req.Context(), &lt))
	start := time.Now()
	resp, err := backendClient.Do(req)
	if err != nil {
		return 0, 0, err
	}
	d := time.Since(start) - lt.d // without the name lookup
	resp.Body.Close()
	if resp.StatusCode >= 500 {
		return d, resp.StatusCode, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return d, resp.StatusCode, nil
}
