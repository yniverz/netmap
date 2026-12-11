package paths

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/yniverz/netmap/internal/geo"
	"github.com/yniverz/netmap/internal/llm"
)

// Where the routers of the probes' traceroutes are, for the Geo route map. Every router address gets a place
// from, in this order: the overlay (hop_locations), the sites themselves (their public address and LAN ranges),
// a code in its reverse-DNS name (geo.FromName), or – for names the rules can't read – a language model's
// reading of the name (cached per name; asked in the background, a few dozen names at a time). Every place
// except the overlay's is checked against the fastest answer the router gave each site: it can't be farther
// than light in fibre gets in that time.

// geoName is what the language model said about one name (City nil: the name holds no location hint).
type geoName struct {
	City  *geo.City `json:"city,omitempty"`
	Conf  string    `json:"confidence,omitempty"`
	Model string    `json:"model,omitempty"`
	At    time.Time `json:"at"`
}

type geoState struct {
	mu      sync.Mutex
	names   map[string]geoName
	waiting int // names that still need the model
	lastErr string
	lastAt  time.Time
	asked   int // names sent to a model since start
	running bool
}

// HopPlace is where one router address is – or was claimed to be and can't be.
type HopPlace struct {
	*geo.Loc
	Name    string   `json:"name,omitempty"`
	Claimed *geo.Loc `json:"claimed,omitempty"` // a place the RTT rules out
	Why     string   `json:"why,omitempty"`
}

// GeoView is GET /api/v1/geo.
type GeoView struct {
	Hops    map[string]HopPlace `json:"hops"`
	LLM     []llm.Status        `json:"llm"`
	Waiting int                 `json:"waiting"` // names waiting for the model
	Asked   int                 `json:"asked"`
	LastErr string              `json:"last_error,omitempty"`
	LastAt  time.Time           `json:"last_at,omitzero"`
}

const geoBatch = 30

func (b *Core) geoPath() string { return filepath.Join(b.cfg.DataDir, "geo.json") }

func (b *Core) geoLoad() {
	b.geo.names = map[string]geoName{}
	raw, err := os.ReadFile(b.geoPath())
	if err != nil {
		return
	}
	if err := json.Unmarshal(raw, &b.geo.names); err != nil {
		b.cfg.Log.Warn("geo cache unreadable, starting afresh", "err", err)
		b.geo.names = map[string]geoName{}
	}
}

func (b *Core) geoSave() {
	b.geo.mu.Lock()
	raw, err := json.MarshalIndent(b.geo.names, "", " ")
	b.geo.mu.Unlock()
	if err != nil {
		return
	}
	tmp := b.geoPath() + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err == nil {
		_ = os.Rename(tmp, b.geoPath())
	}
}

// hopSeen: one router address as the traceroutes show it.
type hopSeen struct {
	name string
	rtt  map[string]float64 // site -> fastest answer (ms)
}

// geoHops collects every router of every kept route (lock held).
func (b *Core) geoHops() map[string]*hopSeen {
	out := map[string]*hopSeen{}
	for k, list := range b.routes {
		tk := b.tasks[k]
		if tk == nil {
			continue
		}
		for _, e := range list {
			for i, h := range e.Hops {
				if h.IP == "" || (e.Reach && i == len(e.Hops)-1) { // the target itself (often anycast) is no router
					continue
				}
				s := out[h.IP]
				if s == nil {
					s = &hopSeen{rtt: map[string]float64{}}
					out[h.IP] = s
				}
				if h.Name != "" {
					s.name = h.Name
				}
				if h.RTT > 0 && (s.rtt[tk.From] == 0 || h.RTT < s.rtt[tk.From]) {
					s.rtt[tk.From] = h.RTT
				}
			}
		}
	}
	return out
}

func (b *Core) overrides() []geo.Override {
	if b.ov == nil || b.ov.Lean == nil {
		return nil
	}
	return b.ov.Lean.HopLocations
}

// ownPlace: an address of a site (its public address or inside its LAN) is where the site is (lock held).
func (b *Core) ownPlace(ip string) *geo.Loc {
	if b.topo == nil {
		return nil
	}
	for _, s := range b.topo.Sites {
		if len(s.Location) == 2 && (s.PublicIP == ip || b.topo.SiteOfAddr(ip) == s.ID) {
			return &geo.Loc{City: geo.City{Name: s.Label, Lat: s.Location[0], Lon: s.Location[1]}, Source: "own", Detail: s.ID, Conf: "high"}
		}
	}
	return nil
}

// placeOf: the place of one router before the RTT check (lock held; takes geo.mu).
func (b *Core) placeOf(ip, name string) *geo.Loc {
	for _, o := range b.overrides() {
		if o.Matches(ip, name) {
			return &geo.Loc{City: o.City, Source: "override", Detail: o.Match, Conf: "high"}
		}
	}
	if l := b.ownPlace(ip); l != nil {
		return l
	}
	if name == "" || !geo.Public(ip) {
		return nil
	}
	if c, code, ok := geo.FromName(name); ok {
		return &geo.Loc{City: c, Source: "rule", Detail: code, Conf: "high"}
	}
	b.geo.mu.Lock()
	g, ok := b.geo.names[strings.ToLower(name)]
	b.geo.mu.Unlock()
	if ok && g.City != nil {
		return &geo.Loc{City: *g.City, Source: "llm", Detail: g.Model, Conf: g.Conf}
	}
	return nil
}

// Geo places every router the traceroutes show.
func (b *Core) Geo() GeoView {
	b.mu.RLock()
	defer b.mu.RUnlock()
	v := GeoView{Hops: map[string]HopPlace{}}
	for ip, s := range b.geoHops() {
		l := b.placeOf(ip, s.name)
		if l == nil {
			if s.name != "" {
				v.Hops[ip] = HopPlace{Name: s.name}
			}
			continue
		}
		hp := HopPlace{Loc: l, Name: s.name}
		if l.Source != "override" && l.Source != "own" {
			hp.Why = b.ruledOut(l.City, s.rtt)
			if hp.Why != "" {
				hp.Claimed, hp.Loc = l, nil
			}
		}
		v.Hops[ip] = hp
	}
	if ch, ok := b.cfg.LLM.(interface{ Statuses() []llm.Status }); ok {
		v.LLM = ch.Statuses()
	}
	b.geo.mu.Lock()
	v.Waiting, v.Asked, v.LastErr, v.LastAt = b.geo.waiting, b.geo.asked, b.geo.lastErr, b.geo.lastAt
	b.geo.mu.Unlock()
	return v
}

// ruledOut: why a router can't be at c, given how fast it answered which site ("" = it can) (lock held).
func (b *Core) ruledOut(c geo.City, rtt map[string]float64) string {
	sites := make([]string, 0, len(rtt))
	for s := range rtt {
		sites = append(sites, s)
	}
	sort.Strings(sites)
	for _, sid := range sites {
		s := b.topo.Site(sid)
		if s == nil || len(s.Location) != 2 {
			continue
		}
		if !geo.Plausible(c, s.Location[0], s.Location[1], rtt[sid]) {
			d := geo.Distance(s.Location[0], s.Location[1], c.Lat, c.Lon)
			return fmt.Sprintf("answers %s in %.1f ms, so it is at most %.0f km away – %s is %.0f km away", s.Label, rtt[sid], geo.Reach(rtt[sid]), c.Name, d)
		}
	}
	return ""
}

// geoLoop asks the language model about new names: a minute after start, then every 10 minutes.
func (b *Core) geoLoop(ctx context.Context) {
	if b.cfg.LLM == nil {
		return
	}
	t := time.NewTimer(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			b.geoLookup(ctx)
			t.Reset(10 * time.Minute)
		}
	}
}

// geoTodo: names no rule places and the model hasn't seen (or found nothing in more than 30 days ago).
func (b *Core) geoTodo() []string {
	b.mu.RLock()
	defer b.mu.RUnlock()
	seen := map[string]bool{}
	var todo []string
	b.geo.mu.Lock()
	defer b.geo.mu.Unlock()
	for ip, s := range b.geoHops() {
		n := strings.ToLower(strings.TrimSuffix(s.name, "."))
		if n == "" || seen[n] || !geo.Public(ip) {
			continue
		}
		seen[n] = true
		if b.ownPlace(ip) != nil {
			continue
		}
		over := false
		for _, o := range b.overrides() {
			over = over || o.Matches(ip, n)
		}
		if _, _, ok := geo.FromName(n); ok || over {
			continue
		}
		if g, ok := b.geo.names[n]; ok && (g.City != nil || time.Since(g.At) < 30*24*time.Hour) {
			continue
		}
		todo = append(todo, n)
	}
	sort.Strings(todo)
	b.geo.waiting = len(todo)
	return todo
}

const geoSystem = `You place internet routers on a map from their reverse-DNS names. For each name, give the city where that router most likely is, judged only from location hints inside the name: airport (IATA) codes, UN/LOCODEs, city names or their usual abbreviations (ffm = Frankfurt), internet exchange names (DE-CIX Frankfurt, AMS-IX), and naming schemes of carriers you know. If the name holds no location hint, answer with an empty city and 0 for both coordinates. Never place a router at its operator's headquarters or where its IP address is registered: those say nothing about where the router is. Answer with the English city name, the ISO 3166 country code, the city's latitude and longitude, and how sure you are (high: an unambiguous code; medium: a likely reading; low: a guess).`

var geoSchema = json.RawMessage(`{"type":"object","additionalProperties":false,"required":["routers"],"properties":{"routers":{"type":"array","items":{"type":"object","additionalProperties":false,"required":["name","city","country","latitude","longitude","confidence"],"properties":{"name":{"type":"string"},"city":{"type":"string"},"country":{"type":"string"},"latitude":{"type":"number"},"longitude":{"type":"number"},"confidence":{"type":"string","enum":["high","medium","low"]}}}}}}`)

// geoLookup sends up to two batches of new names to the model.
func (b *Core) geoLookup(ctx context.Context) {
	b.geo.mu.Lock()
	if b.geo.running {
		b.geo.mu.Unlock()
		return
	}
	b.geo.running = true
	b.geo.mu.Unlock()
	defer func() { b.geo.mu.Lock(); b.geo.running = false; b.geo.mu.Unlock() }()
	todo := b.geoTodo()
	if len(todo) == 0 {
		return
	}
	if ok, note := b.cfg.LLM.Ready(); !ok {
		b.geo.mu.Lock()
		b.geo.lastErr = note
		b.geo.mu.Unlock()
		return
	}
	for i := 0; i < len(todo) && i < 2*geoBatch; i += geoBatch {
		batch := todo[i:min(i+geoBatch, len(todo))]
		err := b.geoAsk(ctx, batch)
		b.geo.mu.Lock()
		b.geo.lastAt = time.Now()
		b.geo.lastErr = ""
		if err != nil {
			b.geo.lastErr = err.Error()
		}
		b.geo.mu.Unlock()
		if err != nil {
			b.cfg.Log.Warn("geo: language model", "err", err)
			return
		}
	}
	b.geoTodo() // updates the waiting count
	b.geoSave()
}

func (b *Core) geoAsk(ctx context.Context, names []string) error {
	ctx, cancel := context.WithTimeout(ctx, 12*time.Minute)
	defer cancel()
	prompt := "Routers:\n" + strings.Join(names, "\n") + "\n"
	ans, err := b.cfg.LLM.Ask(ctx, llm.Request{System: geoSystem, Prompt: prompt, Schema: geoSchema})
	if err != nil {
		return err
	}
	var out struct {
		Routers []struct {
			Name       string  `json:"name"`
			City       string  `json:"city"`
			Country    string  `json:"country"`
			Lat        float64 `json:"latitude"`
			Lon        float64 `json:"longitude"`
			Confidence string  `json:"confidence"`
		} `json:"routers"`
	}
	if err := json.Unmarshal([]byte(ans.Text), &out); err != nil {
		return fmt.Errorf("answer is not the expected JSON: %w", err)
	}
	want := map[string]bool{}
	for _, n := range names {
		want[n] = true
	}
	now := time.Now()
	b.geo.mu.Lock()
	defer b.geo.mu.Unlock()
	b.geo.asked += len(names)
	for _, r := range out.Routers {
		n := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(r.Name), "."))
		if !want[n] {
			continue
		}
		delete(want, n)
		g := geoName{Conf: r.Confidence, Model: ans.Model, At: now}
		if c, ok := geo.Lookup(r.City); ok && r.City != "" {
			g.City = &c // the table's coordinates, so routers of one city meet in one place
		} else if r.City != "" && (r.Lat != 0 || r.Lon != 0) && math.Abs(r.Lat) <= 90 && math.Abs(r.Lon) <= 180 {
			g.City = &geo.City{Name: r.City, Country: strings.ToUpper(r.Country), Lat: r.Lat, Lon: r.Lon}
		}
		b.geo.names[n] = g
	}
	for n := range want { // left out of the answer: nothing found
		b.geo.names[n] = geoName{Model: ans.Model, At: now}
	}
	b.cfg.Log.Info("geo: names placed by the language model", "names", len(names), "model", ans.Model, "in_tokens", ans.InTokens, "out_tokens", ans.OutTokens)
	return nil
}

// WorkerRoutes registers the worker protocol when a worker backend is configured (its own bearer token).
func (b *Core) WorkerRoutes(mux *http.ServeMux) {
	if b.cfg.Worker != nil {
		b.cfg.Worker.Routes(mux)
	}
}
