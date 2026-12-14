package paths

import (
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/yniverz/netmap/internal/facts"
)

// What the core learns by itself – from the probes' facts, its own results and the traceroutes – instead of
// being told in the overlay.

type macSeen struct {
	IP   string    `json:"ip"`
	Seen time.Time `json:"seen"`
}

// takeFacts stores a probe's report (lock held). It says whether something the plan depends on changed.
func (b *Core) takeFacts(p *probeState, r *facts.Report, now time.Time) bool {
	if r == nil {
		return false
	}
	for _, n := range r.Neighbours {
		mac := facts.NormMAC(n.MAC)
		if mac == "" {
			continue
		}
		if cur, ok := b.macs[mac]; !ok || cur.IP != n.IP || now.Sub(cur.Seen) > time.Hour {
			b.dirty = true
		}
		b.macs[mac] = macSeen{IP: n.IP, Seen: now}
	}
	for mac, m := range b.macs {
		if now.Sub(m.Seen) > 7*24*time.Hour {
			delete(b.macs, mac)
		}
	}
	old := p.Facts
	keep := *r
	keep.Neighbours = nil // the MAC table holds them
	p.Facts = &keep
	if old == nil {
		return true
	}
	return old.Gateway != r.Gateway || old.PublicIP != r.PublicIP && r.PublicIP != "" || !old.NetBird.Same(r.NetBird)
}

// Learned: what the probes found out, by site label (for the model: routers, VM addresses, NetBird checks).
func (b *Core) Learned() facts.Learned {
	b.mu.RLock()
	defer b.mu.RUnlock()
	l := facts.Learned{Gateways: map[string]string{}, PublicIPs: map[string]string{}, MACs: map[string]string{}}
	for mac, m := range b.macs {
		l.MACs[mac] = m.IP
	}
	if b.topo == nil {
		return l
	}
	gws, pubs := map[string][]string{}, map[string][]string{}
	seenNB := map[string]bool{}
	names := make([]string, 0, len(b.probes))
	for n := range b.probes {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		p := b.probes[n]
		s := b.topo.Site(p.Site)
		if p.Facts == nil || s == nil {
			continue
		}
		if g := p.Facts.Gateway; g != "" && b.topo.SiteOfAddr(g) == s.ID {
			gws[s.Label] = append(gws[s.Label], g)
		}
		pubs[s.Label] = append(pubs[s.Label], p.Facts.PublicIP)
		if nb := p.Facts.NetBird; nb != nil {
			if l.NetBird.Management == "" {
				l.NetBird.Management = nb.Management
			}
			if l.NetBird.Signal == "" {
				l.NetBird.Signal = nb.Signal
			}
			for _, r := range nb.Relays {
				if !seenNB[r] {
					seenNB[r] = true
					l.NetBird.Relays = append(l.NetBird.Relays, r)
				}
			}
		}
	}
	for s, v := range gws {
		l.Gateways[s] = facts.Majority(v)
	}
	for s, v := range pubs {
		if m := facts.Majority(v); m != "" {
			l.PublicIPs[s] = m
		}
	}
	sort.Strings(l.NetBird.Relays)
	return l
}

// enrich adds what the core learned to a freshly built topology (lock held).
func (b *Core) enrich(t *Topology) {
	// public addresses: where NetBird sees the site's peers connect from (it notices a reconnect within seconds);
	// what the site's probes see only where NetBird has none (a site whose gateways reach management over the LAN)
	pubs := map[string][]string{}
	for _, p := range b.probes {
		if p.Facts != nil && p.Facts.PublicIP != "" {
			pubs[b.siteOfProbe(t, p)] = append(pubs[b.siteOfProbe(t, p)], p.Facts.PublicIP)
		}
	}
	for _, s := range t.Sites {
		if ip := facts.Majority(pubs[s.ID]); ip != "" && s.PublicIP == "" {
			s.PublicIP = ip
		}
	}
	t.ISP = b.providerRouters(t)
}

// providerRouters: per site, the provider's first router – a public hop that every one of the site's latest
// traceroutes to the internet anchors passes (the part of the way out all routes share) and that answers pings.
// Only the first three public hops count (further on it isn't the provider any more), never a trace's destination.
// A hop seen on one route only is a backbone router toward that destination, not the site's provider router; a
// provider whose shared routers answer traceroutes but no pings (common for access routers) gets no such check.
func (b *Core) providerRouters(t *Topology) map[string]string {
	out := map[string]string{}
	traces := map[string][][]string{} // site → per trace its first public hops, in order
	for key, list := range b.routes {
		if !strings.HasPrefix(key, "tr:anchor:") || len(list) == 0 {
			continue
		}
		id, probe, _ := strings.Cut(key, "|")
		dest := strings.TrimPrefix(id, "tr:anchor:")
		p := b.probes[probe]
		if p == nil {
			continue
		}
		last := list[len(list)-1]
		if time.Since(last.Last) > 24*time.Hour {
			continue
		}
		var first []string
		for _, h := range last.Hops {
			a, err := netip.ParseAddr(h.IP)
			if err != nil || private(h.IP) || a.IsLoopback() {
				continue
			}
			if len(first) == 3 || h.IP == dest {
				break
			}
			first = append(first, h.IP)
		}
		if len(first) > 0 {
			site := b.siteOfProbe(t, p)
			traces[site] = append(traces[site], first)
		}
	}
	for site, tr := range traces {
		if site == "" || t.Site(site) == nil {
			continue
		}
		in := func(l []string, ip string) bool { return slices.Contains(l, ip) }
		// candidates in the order of the shortest trace (all start at the same uplink), shared by all traces
		sort.Slice(tr, func(i, j int) bool {
			return len(tr[i]) < len(tr[j]) || len(tr[i]) == len(tr[j]) && strings.Join(tr[i], ",") < strings.Join(tr[j], ",")
		})
		for _, ip := range tr[0] {
			shared := true
			for _, l := range tr[1:] {
				shared = shared && in(l, ip)
			}
			if shared && !b.noEcho[ip] { // answers traceroutes but not pings: try the next shared one
				out[site] = ip
				break
			}
		}
	}
	return out
}

// applyLearned: the ways of testing public addresses and the dropped checks (lock held).
func (b *Core) applyLearned(t *Topology) {
	for _, s := range t.Sites {
		if m := b.pubMode[s.ID]; m != "" && !s.PublicCheckSet {
			s.PublicCheck = m
		}
	}
	t.Skip = map[string]bool{}
	for k := range b.skip {
		t.Skip[k] = true
	}
}

func (b *Core) siteOfProbe(t *Topology, p *probeState) string {
	if p.Site != "" {
		return p.Site
	}
	if p.CfgSite != "" {
		for _, s := range t.Sites {
			if strings.EqualFold(s.ID, p.CfgSite) || strings.EqualFold(s.Label, p.CfgSite) {
				return s.ID
			}
		}
	}
	return ""
}

// sig: what a check measures, independent of its id – a check that keeps measuring the same thing under a new
// id (an overlay entry replaced by a derived one) keeps its history.
func sig(tk *Task) string {
	return tk.Probe + "|" + tk.Spec.Kind + "|" + strconv.Itoa(tk.Spec.Port) + "|" + tk.Spec.Target + "|" + tk.Spec.Host
}

// carry moves history to renamed checks and drops it where a check keeps its id but measures something else –
// another kind, port or target (lock held).
func (b *Core) carry(tasks []*Task) {
	live := map[string]bool{}
	for _, tk := range tasks {
		if !tk.Trace && tk.Kind != KReport {
			live[tk.Key()] = true
		}
	}
	orphans := map[string][]string{}
	for k, s := range b.sigs {
		if !live[k] && b.hist[k] != nil {
			orphans[s] = append(orphans[s], k)
		}
	}
	for _, ks := range orphans {
		sort.Strings(ks)
	}
	for _, tk := range tasks {
		if tk.Trace || tk.Kind == KReport {
			continue
		}
		key, s := tk.Key(), sig(tk)
		if old, ok := b.sigs[key]; ok && old != s {
			// parked, not dropped: at a start the first plan may lack what the probes learned (a public address,
			// a LAN address) and the check returns to what it measured a moment later
			if b.hist[key] != nil {
				b.parked[key+"\x00"+old] = parkedHist{h: b.hist[key], at: time.Now()}
				delete(b.hist, key)
			}
			if ph, ok := b.parked[key+"\x00"+s]; ok {
				b.hist[key] = ph.h
				delete(b.parked, key+"\x00"+s)
				b.cfg.Log.Info("check measures what it did before, history back", "check", key, "now", s)
			} else {
				b.cfg.Log.Info("check measures something else now, history restarts", "check", key, "was", old, "now", s)
			}
		}
		if b.hist[key] == nil {
			if ks := orphans[s]; len(ks) > 0 {
				from := ks[0]
				orphans[s] = ks[1:]
				b.move(from, key)
				delete(b.sigs, from)
			}
		}
		b.sigs[key] = s
	}
	for k := range b.sigs {
		if !live[k] && b.hist[k] == nil {
			delete(b.sigs, k)
		}
	}
	for k, ph := range b.parked {
		if time.Since(ph.at) > 24*time.Hour {
			delete(b.parked, k)
		}
	}
	b.dirty = true
}

// parkedHist: the history of a check while it measures something else (see carry).
type parkedHist struct {
	h  *history
	at time.Time
}

// move hands one check's history, series and routes to its new key (lock held).
func (b *Core) move(from, to string) {
	b.cfg.Log.Info("check renamed, keeping its history", "from", from, "to", to)
	b.hist[to] = b.hist[from]
	delete(b.hist, from)
	if s := b.series[from]; s != nil {
		s.Close()
		delete(b.series, from)
	}
	if s := b.series[to]; s != nil {
		s.Close()
		delete(b.series, to)
	}
	dir := filepath.Join(b.cfg.DataDir, "series")
	if _, err := os.Stat(filepath.Join(dir, fileKey(from)+".nmts")); err == nil {
		_ = os.Rename(filepath.Join(dir, fileKey(from)+".nmts"), filepath.Join(dir, fileKey(to)+".nmts"))
	}
	trFrom, trTo := "tr:"+from, "tr:"+to
	if r, ok := b.routes[trFrom]; ok {
		b.routes[trTo] = r
		delete(b.routes, trFrom)
	}
}

// publicModes: how each site's public address is tested – learned when the overlay doesn't say (lock held).
// A mode that ever worked is kept; ping that never got an answer (10 tries from every probe) moves on to
// TCP 443, then TCP 80, then back to ping. It says whether the plan has to change.
var publicModeOrder = []string{"ping", "tcp 443", "tcp 80"}

func (b *Core) publicModes() bool {
	if b.topo == nil {
		return false
	}
	changed := false
	for _, s := range b.topo.Sites {
		var hs []*history
		for _, tk := range b.tasks {
			if tk.Spec.ID == "pub:"+s.ID {
				if h := b.hist[tk.Key()]; h != nil {
					hs = append(hs, h)
				}
			}
		}
		if len(hs) == 0 {
			continue
		}
		ever, tried := false, true
		for _, h := range hs {
			ever = ever || h.EverOK
			tried = tried && len(h.Ring) >= 10
		}
		switch {
		case ever:
			if b.pubMode[s.ID] != s.PublicCheck {
				b.pubMode[s.ID] = s.PublicCheck
				b.dirty = true
			}
		case tried && !s.PublicCheckSet:
			i := slices.Index(publicModeOrder, s.PublicCheck)
			next := publicModeOrder[(i+1)%len(publicModeOrder)]
			b.cfg.Log.Info("public address never answered, trying another way", "site", s.ID, "was", s.PublicCheck, "now", next)
			b.pubMode[s.ID] = next
			changed, b.dirty = true, true
		}
	}
	return changed
}

// silentRouters: a provider router that never answered a ping (30 tries) is replaced by the next public hop of
// the traceroutes (lock held).
func (b *Core) silentRouters() bool {
	changed := false
	for key, tk := range b.tasks {
		if tk.Kind != KISP || b.noEcho[tk.Spec.Target] {
			continue
		}
		if h := b.hist[key]; h != nil && !h.EverOK && len(h.Ring) >= ringSize {
			b.cfg.Log.Info("provider router doesn't answer pings, using the next hop", "router", tk.Spec.Target, "site", tk.Subject)
			b.noEcho[tk.Spec.Target] = true
			changed, b.dirty = true, true
		}
	}
	return changed
}

// backendSkips drops checks that are unreachable from a probe by design (lock held):
//   - a backend that never answered (30 tries) while its service works end to end (a firewall letting only the
//     proxy in);
//   - an extra check that never worked from this probe while it works from another one (an outbound port the
//     probe's provider blocks, e.g. SMTP from a VPS).
func (b *Core) backendSkips(verdicts map[string]Verdict) bool {
	changed := false
	worksFrom := func(prefix, except string) bool {
		for k, v := range verdicts {
			if strings.HasPrefix(k, prefix) && v.State == OK && !strings.HasSuffix(k, "|"+except) {
				return true
			}
		}
		return false
	}
	for key, tk := range b.tasks {
		if tk.Kind != KBackend && tk.Kind != KExtra || b.skip[key] != "" {
			continue
		}
		h := b.hist[key]
		if h == nil || h.EverOK || len(h.Ring) < ringSize {
			continue
		}
		why := ""
		switch {
		case tk.Kind == KBackend && tk.Service != "" && worksFrom("svc:"+tk.Service+"|", ""):
			why = tk.Service + " backend never answered " + tk.Probe + " while it works end to end – not checked directly"
		case tk.Kind == KExtra && worksFrom(tk.ID+"|", tk.Probe):
			why = tk.Name + " never worked from " + tk.Probe + " while it works from other probes – not run there"
		default:
			continue
		}
		b.skip[key] = why
		b.cfg.Log.Info("check unreachable from its probe by design, dropped", "check", key)
		changed, b.dirty = true, true
	}
	return changed
}

// LearnedView is everything learned, for the UI/API.
type LearnedView struct {
	facts.Learned
	ISP          map[string]string `json:"isp"`
	PublicChecks map[string]string `json:"public_checks"`
	Skipped      map[string]string `json:"skipped"`
	Probes       map[string]any    `json:"probes"`
}

func (b *Core) LearnedView() LearnedView {
	v := LearnedView{Learned: b.Learned()}
	b.mu.RLock()
	defer b.mu.RUnlock()
	v.ISP, v.PublicChecks, v.Skipped, v.Probes = map[string]string{}, map[string]string{}, map[string]string{}, map[string]any{}
	if b.topo != nil {
		for k, ip := range b.topo.ISP {
			v.ISP[k] = ip
		}
		for _, s := range b.topo.Sites {
			v.PublicChecks[s.ID] = s.PublicCheck
		}
	}
	for k, r := range b.skip {
		v.Skipped[k] = r
	}
	for n, p := range b.probes {
		if p.Facts != nil {
			v.Probes[n] = p.Facts
		}
	}
	return v
}
