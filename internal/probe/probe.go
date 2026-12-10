// Package probe is `netmap probe`: it fetches its checks from the netmap brain, runs them and sends the
// results back (buffered while the brain is away). Probes also answer each other on a small peer port and
// raise the alarm together when the brain is gone (see watchdog.go).
package probe

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/yniverz/netmap/internal/checks"
	"github.com/yniverz/netmap/internal/paths"
)

// Transport is how a probe reaches the brain.
type Transport interface {
	Tasks(ctx context.Context, h paths.Hello) (paths.TaskResponse, error)
	Results(ctx context.Context, rs []checks.Result) error
	Routes(ctx context.Context, rs []checks.Route) error
}

// HTTP talks to the brain over HTTP(S): each base URL in turn (the mesh address first, the public URL as a
// fallback), sticking to the last one that worked.
type HTTP struct {
	Bases  []string
	Token  string
	Client *http.Client
	mu     sync.Mutex
	good   int
}

func (t *HTTP) do(ctx context.Context, path string, body, out any) error {
	b, err := json.Marshal(body)
	if err != nil {
		return err
	}
	t.mu.Lock()
	start := t.good
	t.mu.Unlock()
	var errs []string
	for i := range t.Bases {
		idx := (start + i) % len(t.Bases)
		err := t.try(ctx, strings.TrimRight(t.Bases[idx], "/")+path, b, out)
		if err == nil {
			t.mu.Lock()
			t.good = idx
			t.mu.Unlock()
			return nil
		}
		errs = append(errs, err.Error())
	}
	return fmt.Errorf("%s", strings.Join(errs, "; "))
}

func (t *HTTP) try(ctx context.Context, url string, body []byte, out any) error {
	cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+t.Token)
	req.Header.Set("Content-Type", "application/json")
	c := t.Client
	if c == nil {
		c = http.DefaultClient
	}
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: HTTP %d %s", url, resp.StatusCode, strings.TrimSpace(string(raw[:min(len(raw), 120)])))
	}
	if out != nil {
		return json.Unmarshal(raw, out)
	}
	return nil
}

func (t *HTTP) Tasks(ctx context.Context, h paths.Hello) (paths.TaskResponse, error) {
	var r paths.TaskResponse
	err := t.do(ctx, "/api/probe/tasks", h, &r)
	return r, err
}
func (t *HTTP) Results(ctx context.Context, rs []checks.Result) error {
	return t.do(ctx, "/api/probe/results", rs, nil)
}
func (t *HTTP) Routes(ctx context.Context, rs []checks.Route) error {
	return t.do(ctx, "/api/probe/routes", rs, nil)
}

// Local is the brain's built-in probe: no network in between.
type Local struct {
	Brain *paths.Brain
	Name  string
}

func (l Local) Tasks(_ context.Context, h paths.Hello) (paths.TaskResponse, error) {
	return l.Brain.Tasks(l.Name, h), nil
}
func (l Local) Results(_ context.Context, rs []checks.Result) error {
	l.Brain.Results(l.Name, rs)
	return nil
}
func (l Local) Routes(_ context.Context, rs []checks.Route) error {
	l.Brain.Routes(l.Name, rs)
	return nil
}

// Probe runs checks.
type Probe struct {
	Transport Transport
	Version   string
	Log       *slog.Logger
	// OnTasks is called with every task answer (the watchdog keeps the peers and notifier settings)
	OnTasks func(paths.TaskResponse)
	// OnContact is called after every exchange with the brain (ok = it answered)
	OnContact func(ok bool)
	// Facts gathers what the probe reports about where it runs (nil = nothing)
	Facts *Gatherer

	mu      sync.Mutex
	tasks   map[string]checks.Spec
	next    map[string]time.Time
	running map[string]bool
	buf     []checks.Result
	routes  []checks.Route
}

// LocalAddrs: the machine's mesh address (100.64.0.0/10) and private LAN addresses.
func LocalAddrs() (mesh string, lan []string) {
	addrs, _ := net.InterfaceAddrs()
	cgnat := netip.MustParsePrefix("100.64.0.0/10")
	for _, a := range addrs {
		pfx, err := netip.ParsePrefix(a.String())
		if err != nil || !pfx.Addr().Is4() {
			continue
		}
		ip := pfx.Addr()
		switch {
		case cgnat.Contains(ip):
			if mesh == "" {
				mesh = ip.String()
			}
		case ip.IsPrivate() && !netip.MustParsePrefix("172.16.0.0/12").Contains(ip):
			lan = append(lan, ip.String())
		}
	}
	sort.Strings(lan)
	return
}

func (p *Probe) refresh(ctx context.Context) error {
	mesh, lan := LocalAddrs()
	h := paths.Hello{Version: p.Version, MeshIP: mesh, LANIPs: lan}
	if p.Facts != nil {
		h.Facts = p.Facts.Report(ctx, lan)
	}
	resp, err := p.Transport.Tasks(ctx, h)
	if p.OnContact != nil {
		p.OnContact(err == nil)
	}
	if err != nil {
		return err
	}
	if p.OnTasks != nil {
		p.OnTasks(resp)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	fresh := map[string]checks.Spec{}
	for _, c := range resp.Checks {
		if c.Interval < 10 {
			c.Interval = 60
		}
		fresh[c.ID] = c
		next, ok := p.next[c.ID]
		switch {
		case c.Slot > 0 && (!ok || !onSlot(next, c)):
			p.next[c.ID] = slotAfter(time.Now(), c)
		case !ok:
			p.next[c.ID] = time.Now().Add(time.Duration(rand.IntN(c.Interval)) * time.Second)
		}
	}
	p.tasks = fresh
	return nil
}

func (p *Probe) flush(ctx context.Context) error {
	p.mu.Lock()
	routes := p.routes
	p.mu.Unlock()
	if len(routes) > 0 {
		err := p.Transport.Routes(ctx, routes)
		if p.OnContact != nil {
			p.OnContact(err == nil)
		}
		if err != nil {
			return err
		}
		p.mu.Lock()
		p.routes = p.routes[len(routes):]
		p.mu.Unlock()
	}
	for {
		p.mu.Lock()
		batch := p.buf
		if len(batch) > 2000 {
			batch = batch[:2000]
		}
		p.mu.Unlock()
		if len(batch) == 0 {
			return nil
		}
		err := p.Transport.Results(ctx, batch)
		if p.OnContact != nil {
			p.OnContact(err == nil)
		}
		if err != nil {
			return err
		}
		p.mu.Lock()
		p.buf = p.buf[len(batch):]
		p.mu.Unlock()
	}
}

// Buffered: results waiting for the brain.
func (p *Probe) Buffered() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.buf)
}

// Run works until ctx ends.
func (p *Probe) Run(ctx context.Context) {
	if p.Log == nil {
		p.Log = slog.Default()
	}
	p.mu.Lock()
	p.tasks, p.next, p.running = map[string]checks.Spec{}, map[string]time.Time{}, map[string]bool{}
	p.mu.Unlock()
	sem := make(chan struct{}, 24)
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	var lastRefresh, lastFlush time.Time
	for {
		now := time.Now()
		p.mu.Lock()
		empty := len(p.tasks) == 0
		p.mu.Unlock()
		// every minute; every 10 s while there is nothing to do yet (the brain may still be starting)
		if now.Sub(lastRefresh) >= 60*time.Second || empty && now.Sub(lastRefresh) >= 10*time.Second {
			if err := p.refresh(ctx); err != nil {
				p.Log.Warn("fetching tasks failed", "err", err)
			}
			lastRefresh = now
		}
		if now.Sub(lastFlush) >= 15*time.Second {
			if err := p.flush(ctx); err != nil {
				p.Log.Warn("sending results failed (kept for the next try)", "err", err, "buffered", p.Buffered())
			}
			lastFlush = now
		}
		p.mu.Lock()
		var due []checks.Spec
		for id, c := range p.tasks {
			if !p.running[id] && !now.Before(p.next[id]) {
				p.running[id] = true
				if c.Slot > 0 {
					p.next[id] = slotAfter(now, c)
				} else {
					p.next[id] = now.Add(time.Duration(c.Interval) * time.Second)
				}
				due = append(due, c)
			}
		}
		p.mu.Unlock()
		for _, c := range due {
			sem <- struct{}{}
			go func(c checks.Spec) {
				defer func() { <-sem }()
				cctx, cancel := context.WithTimeout(ctx, 45*time.Second)
				var r checks.Result
				var rt checks.Route
				if c.Kind == checks.Trace {
					rt = checks.RunTrace(cctx, c)
				} else {
					r = checks.Run(cctx, c)
				}
				cancel()
				p.mu.Lock()
				switch {
				case c.Kind == checks.Trace:
					if len(p.routes) < 2000 {
						p.routes = append(p.routes, rt)
					}
				case len(p.buf) < 50000: // brain away for long: drop the newest rather than grow forever
					p.buf = append(p.buf, r)
				}
				delete(p.running, c.ID)
				p.mu.Unlock()
			}(c)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// slotAfter is the first time after t on the check's slot (unix time % interval == slot-1).
func slotAfter(t time.Time, c checks.Spec) time.Time {
	iv := int64(c.Interval)
	u := t.Unix()
	at := u - u%iv + int64(c.Slot-1)%iv
	for at <= u {
		at += iv
	}
	return time.Unix(at, 0)
}

// onSlot: a planned run is within 3 s of the slot.
func onSlot(next time.Time, c checks.Spec) bool {
	iv := int64(c.Interval)
	d := ((next.Unix()-int64(c.Slot-1))%iv + iv) % iv
	return d <= 3 || d >= iv-3
}
