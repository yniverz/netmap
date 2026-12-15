package paths

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/yniverz/netmap/internal/checks"
	"github.com/yniverz/netmap/internal/llm"
)

// fakeLLM places every name it gets in Hamburg, except names with "nowhere" in them.
type fakeLLM struct{ asked []string }

func (f *fakeLLM) Name() string          { return "fake" }
func (f *fakeLLM) Ready() (bool, string) { return true, "" }
func (f *fakeLLM) Ask(_ context.Context, r llm.Request) (llm.Answer, error) {
	type router struct {
		Name    string  `json:"name"`
		City    string  `json:"city"`
		Country string  `json:"country"`
		Lat     float64 `json:"latitude"`
		Lon     float64 `json:"longitude"`
		Conf    string  `json:"confidence"`
	}
	var out struct {
		Routers []router `json:"routers"`
	}
	for _, line := range splitLines(r.Prompt)[1:] {
		f.asked = append(f.asked, line)
		if line == "x.nowhere.example" {
			out.Routers = append(out.Routers, router{Name: line, Conf: "low"})
			continue
		}
		out.Routers = append(out.Routers, router{Name: line, City: "Hamburg", Country: "DE", Lat: 53.5, Lon: 10, Conf: "medium"})
	}
	b, _ := json.Marshal(out)
	return llm.Answer{Text: string(b), Model: "fake-1"}, nil
}

func splitLines(s string) []string {
	var out []string
	for len(s) > 0 {
		i := 0
		for i < len(s) && s[i] != '\n' {
			i++
		}
		if i > 0 {
			out = append(out, s[:i])
		}
		if i == len(s) {
			break
		}
		s = s[i+1:]
	}
	return out
}

func TestGeoPlaces(t *testing.T) {
	b, _ := testCore(t)
	f := &fakeLLM{}
	b.cfg.LLM = f
	b.topo.Site("a").Location = []float64{48.7, 9.2} // near Stuttgart (made up)
	b.topo.Site("b").Location = []float64{49.0, 8.4} // near Karlsruhe
	var trace *Task
	for _, tk := range b.tasks {
		if tk.Trace && tk.From == "a" && tk.Kind == KAnchor {
			trace = tk
			break
		}
	}
	if trace == nil {
		t.Fatal("no anchor trace from site a")
	}
	b.Routes(trace.Probe, []checks.Route{{Check: trace.ID, Time: time.Now(), Target: trace.Spec.Target, Reached: true, Hops: []checks.Hop{
		{TTL: 1, IP: "10.10.0.1", RTT: 0.3},                                      // the site's router: own LAN
		{TTL: 2, IP: "203.0.113.20", RTT: 1},                                     // site b's public address: own
		{TTL: 3, IP: "198.51.100.71", Name: "ae1.fra20.carrier.example", RTT: 2}, // Frankfurt, possible at 2 ms
		{TTL: 4, IP: "198.51.100.72", Name: "xe-0.ams1.carrier.example", RTT: 2}, // Amsterdam at 2 ms: impossible
		{TTL: 5, IP: "198.51.100.73", Name: "mystery.carrier.example", RTT: 9},   // for the model
		{TTL: 6, IP: "198.51.100.74", Name: "x.nowhere.example", RTT: 9},         // the model finds nothing
		{TTL: 7, IP: "100.68.1.1", RTT: 9},                                       // carrier NAT: never placed
		{TTL: 8, IP: trace.Spec.Target, RTT: 9},
	}}})
	b.geoLookup(context.Background())
	if len(f.asked) != 2 {
		t.Fatalf("the model should get exactly the two unreadable names, got %v", f.asked)
	}
	g := b.Geo()
	want := map[string]string{"10.10.0.1": "own", "203.0.113.20": "own", "198.51.100.71": "rule", "198.51.100.73": "llm"}
	for ip, src := range want {
		if h, ok := g.Hops[ip]; !ok || h.Loc == nil || h.Source != src {
			t.Errorf("%s: want source %s, got %+v", ip, src, h)
		}
	}
	if h := g.Hops["198.51.100.72"]; h.Loc != nil || h.Claimed == nil || h.Claimed.Name != "Amsterdam" || h.Why == "" {
		t.Errorf("Amsterdam at 2 ms must be ruled out: %+v", h)
	}
	if h := g.Hops["198.51.100.74"]; h.Loc != nil || h.Name == "" {
		t.Errorf("a name the model can't place stays unplaced: %+v", h)
	}
	if h := g.Hops["198.51.100.73"]; h.Loc == nil || h.City.Lat != 53.5511 {
		t.Errorf("the model's city should take the table's coordinates: %+v", h)
	}
	// asked once: the next lookup has nothing to do; the cache survives a restart
	b.geoLookup(context.Background())
	if len(f.asked) != 2 {
		t.Fatalf("names must not be asked twice: %v", f.asked)
	}
	b.geoSave()
	b2, err := New(Config{DataDir: b.cfg.DataDir})
	if err != nil {
		t.Fatal(err)
	}
	if g, ok := b2.geo.names["mystery.carrier.example"]; !ok || g.City == nil || g.City.Name != "Hamburg" {
		t.Fatalf("cache not reloaded: %+v", b2.geo.names)
	}
}

func TestShownState(t *testing.T) {
	path := []string{"probe:a1", "uplink:a", "route:a~b", "uplink:b"}
	open, pending := map[string]string{}, map[string]string{}
	if s := shownState(Degraded, path, open, pending); s != OK {
		t.Fatalf("degraded without a problem shows as ok, got %s", s)
	}
	pending["uplink:b"] = PLatency
	if s := shownState(Degraded, path, open, pending); s != Pending {
		t.Fatalf("with a pending problem: pending, got %s", s)
	}
	open["route:a~b"] = PLatency
	if s := shownState(Down, path, open, pending); s != Down {
		t.Fatalf("with an open problem: the measured state, got %s", s)
	}
	if s := shownState(OK, path, open, pending); s != OK {
		t.Fatalf("ok stays ok, got %s", s)
	}
}

// An empty traceroute (nothing came back) is no route: it must not be stored as a route change.
func TestRoutesSkipEmptyTrace(t *testing.T) {
	b, _ := testCore(t)
	var trace *Task
	for _, tk := range b.tasks {
		if tk.Trace {
			trace = tk
			break
		}
	}
	if trace == nil {
		t.Fatal("no trace task")
	}
	hops := []checks.Hop{{TTL: 1, IP: "198.51.100.1", RTT: 1}, {TTL: 2, IP: trace.Spec.Target, RTT: 2}}
	b.Routes(trace.Probe, []checks.Route{{Check: trace.ID, Time: time.Now(), Target: trace.Spec.Target, Reached: true, Hops: hops}})
	b.Routes(trace.Probe, []checks.Route{{Check: trace.ID, Time: time.Now(), Target: trace.Spec.Target}})
	list := b.routes[trace.ID+"|"+trace.Probe]
	if len(list) != 1 || len(list[0].Hops) != 2 {
		t.Fatalf("want the one real route, got %+v", list)
	}
}
