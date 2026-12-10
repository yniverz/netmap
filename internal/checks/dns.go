package checks

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"time"
)

// Name resolution for checks. By default the system resolver is used. With SetDNS the checks ask the
// given public resolvers first – so they see what an outside visitor sees, independent of local DNS
// overrides – and fall back to the system resolver only for names the public ones don't know (local-only
// names). An unreachable public resolver is not a reason to fall back: that is part of what is measured.

var public atomic.Pointer[net.Resolver]

// localResolver is the system resolver (a variable for tests).
var localResolver = net.DefaultResolver
var publicServers atomic.Value // []string, for display

// SetDNS makes checks resolve via these servers (host or host:port); empty = system resolver.
func SetDNS(servers []string) error {
	var addrs []string
	for _, s := range servers {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if _, _, err := net.SplitHostPort(s); err != nil {
			s = net.JoinHostPort(s, "53")
		}
		if host, _, _ := net.SplitHostPort(s); net.ParseIP(host) == nil {
			return fmt.Errorf("DNS server %q must be an IP address", s)
		}
		addrs = append(addrs, s)
	}
	publicServers.Store(addrs)
	if len(addrs) == 0 {
		public.Store(nil)
		return nil
	}
	var next atomic.Uint32
	r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		// rotate through the servers; the Go resolver retries, so a dead one is skipped
		a := addrs[int(next.Add(1))%len(addrs)]
		d := net.Dialer{Timeout: 2 * time.Second}
		c, err := d.DialContext(ctx, network, a)
		if err == nil {
			// a server that doesn't answer costs 2 s, not the Go resolver's 5 s, before the next one is tried
			c.SetDeadline(time.Now().Add(2 * time.Second))
		}
		return c, err
	}}
	public.Store(r)
	return nil
}

// DNSServers returns the configured public resolvers (nil = system resolver).
func DNSServers() []string {
	s, _ := publicServers.Load().([]string)
	return s
}

// lookup4 resolves host to IPv4 addresses (public resolvers first, see above).
func lookup4(ctx context.Context, host string) ([]net.IP, error) {
	if r := public.Load(); r != nil {
		ips, err := r.LookupIP(ctx, "ip4", host)
		if err == nil && len(ips) > 0 {
			return ips, nil
		}
		var de *net.DNSError
		if err != nil && !(errors.As(err, &de) && de.IsNotFound) {
			return nil, err // resolver unreachable, timeout …: no local fallback
		}
		// unknown to the public resolvers: a local-only name
	}
	return localResolver.LookupIP(ctx, "ip4", host)
}

// lookupTimer collects how long the name lookups of one measurement took, so the check can leave them out:
// a check measures the path to its target, and a public resolver's cache misses (+10…20 ms whenever a record's
// TTL runs out) would otherwise show up as delay on that path. Lookup failures still fail the check.
type lookupTimer struct{ d time.Duration }

type lookupTimerKey struct{}

// withLookupTimer returns a context whose dials add their lookup time to t.
func withLookupTimer(ctx context.Context, t *lookupTimer) context.Context {
	return context.WithValue(ctx, lookupTimerKey{}, t)
}

// dial connects to host:port, resolving host like the other checks (the lookup's time goes to the context's
// lookupTimer, if any).
func dial(ctx context.Context, network, addr string, timeout time.Duration) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	d := net.Dialer{Timeout: timeout}
	if net.ParseIP(host) != nil {
		return d.DialContext(ctx, network, addr)
	}
	t0 := time.Now()
	ips, err := lookup4(ctx, host)
	if t, ok := ctx.Value(lookupTimerKey{}).(*lookupTimer); ok {
		t.d += time.Since(t0)
	}
	if err != nil {
		return nil, err
	}
	var last error
	for _, ip := range ips {
		c, err := d.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if err == nil {
			return c, nil
		}
		last = err
	}
	return nil, last
}

// dnsCheck looks host up (A and AAAA) and succeeds when one of its addresses is in expect. Public resolvers
// only when set – the point is what the world sees, a local override must not make it look right.
func dnsCheck(ctx context.Context, host string, expect []string) (time.Duration, error) {
	r := public.Load()
	if r == nil {
		r = localResolver
	}
	start := time.Now()
	addrs, err := r.LookupNetIP(ctx, "ip", host)
	took := time.Since(start)
	if err != nil {
		return 0, err
	}
	got := make([]string, 0, len(addrs))
	for _, a := range addrs {
		a = a.Unmap()
		for _, e := range expect {
			if ea, err := netip.ParseAddr(e); err == nil && ea.Unmap() == a {
				return took, nil
			}
		}
		got = append(got, a.String())
	}
	if len(got) == 0 {
		return 0, fmt.Errorf("%s has no address", host)
	}
	return 0, fmt.Errorf("%s points to %s, expected %s", host, strings.Join(got, ", "), strings.Join(expect, " or "))
}

// Lookup4 resolves a name to IPv4 addresses the way checks do (public resolvers first).
func Lookup4(ctx context.Context, host string) ([]string, error) {
	ips, err := lookup4(ctx, host)
	out := make([]string, 0, len(ips))
	for _, ip := range ips {
		out = append(out, ip.String())
	}
	return out, err
}

// LookupMX returns a domain's mail exchangers (names without the trailing dot), via the public resolvers.
func LookupMX(ctx context.Context, domain string) ([]string, error) {
	r := public.Load()
	if r == nil {
		r = localResolver
	}
	mx, err := r.LookupMX(ctx, domain)
	out := make([]string, 0, len(mx))
	for _, m := range mx {
		if h := strings.TrimSuffix(m.Host, "."); h != "" {
			out = append(out, h)
		}
	}
	return out, err
}
