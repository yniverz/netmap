// Package probe is `netmap probe`: it fetches its checks from a netmap server, runs them and
// sends the results back. It only makes outbound HTTPS requests.
package probe

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/yniverz/netmap/internal/checks"
)

type Probe struct {
	Server string // base URL of the netmap server
	Token  string
	Local  string // the private networks it sits in (comma-separated), told to the server
	Log    *slog.Logger
	HTTP   *http.Client

	mu      sync.Mutex
	tasks   map[string]checks.Spec
	next    map[string]time.Time
	running map[string]bool
	buf     []checks.Result
	routes  []checks.Route
}

func (p *Probe) do(ctx context.Context, method, path string, body any, out any) error {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(p.Server, "/")+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+p.Token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := p.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s %s: HTTP %d %s", method, path, resp.StatusCode, strings.TrimSpace(string(b[:min(len(b), 200)])))
	}
	if out != nil {
		return json.Unmarshal(b, out)
	}
	return nil
}

func (p *Probe) refresh(ctx context.Context) error {
	var resp struct {
		Probe  string        `json:"probe"`
		Checks []checks.Spec `json:"checks"`
	}
	if err := p.do(ctx, http.MethodGet, "/api/probe/tasks?local="+url.QueryEscape(p.Local), nil, &resp); err != nil {
		return err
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
			p.next[c.ID] = slotAfter(time.Now(), c) // the server's slot (it follows the server's own schedule)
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
		if err := p.do(ctx, http.MethodPost, "/api/probe/routes", routes, nil); err != nil {
			return err
		}
		p.mu.Lock()
		p.routes = p.routes[len(routes):]
		p.mu.Unlock()
	}
	p.mu.Lock()
	batch := p.buf
	if len(batch) > 1000 {
		batch = batch[:1000]
	}
	p.mu.Unlock()
	if len(batch) == 0 {
		return nil
	}
	if err := p.do(ctx, http.MethodPost, "/api/probe/results", batch, nil); err != nil {
		return err
	}
	p.mu.Lock()
	p.buf = p.buf[len(batch):]
	p.mu.Unlock()
	return nil
}

// Run works until ctx ends.
func (p *Probe) Run(ctx context.Context) {
	if p.HTTP == nil {
		p.HTTP = &http.Client{Timeout: 30 * time.Second}
	}
	if p.Log == nil {
		p.Log = slog.Default()
	}
	p.tasks, p.next, p.running = map[string]checks.Spec{}, map[string]time.Time{}, map[string]bool{}
	sem := make(chan struct{}, 16)
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	var lastRefresh, lastFlush time.Time
	for {
		now := time.Now()
		if now.Sub(lastRefresh) >= 60*time.Second {
			if err := p.refresh(ctx); err != nil {
				p.Log.Warn("fetching tasks failed", "err", err)
			} else {
				p.mu.Lock()
				p.Log.Info("tasks", "checks", len(p.tasks))
				p.mu.Unlock()
			}
			lastRefresh = now
		}
		if now.Sub(lastFlush) >= 15*time.Second {
			if err := p.flush(ctx); err != nil {
				p.Log.Warn("sending results failed (kept for the next try)", "err", err)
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
				cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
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
				case len(p.buf) < 20000: // server away for long: drop the newest rather than grow forever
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

// onSlot: a planned run is within 3 s of the slot (the server's schedule moves a little now and then).
func onSlot(next time.Time, c checks.Spec) bool {
	iv := int64(c.Interval)
	d := ((next.Unix()-int64(c.Slot-1))%iv + iv) % iv
	return d <= 3 || d >= iv-3
}
