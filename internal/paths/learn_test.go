package paths

import (
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/yniverz/netmap/internal/checks"
)

func taskByID(b *Brain, id, probe string) *Task { return b.tasks[id+"|"+probe] }

// an overlay check replaced by a derived one that measures the same keeps its history
func TestRenamedCheckKeepsHistory(t *testing.T) {
	b, _ := testBrain(t)
	b.topo.Extras = []Extra{{Name: "ISP gateway", Kind: checks.Ping, Target: "198.51.100.1"}}
	b.mu.Lock()
	b.replan()
	b.mu.Unlock()
	if taskByID(b, "x:ISP gateway", "a1") == nil {
		t.Fatal("extra check not planned")
	}
	b.Results("a1", []checks.Result{{Check: "x:ISP gateway", Time: time.Now(), Sent: 5, Received: 5, Med: 3}})
	// the overlay entry goes, the brain learned the same router from the traceroutes
	b.topo.Extras = nil
	b.topo.ISP = map[string]string{"a": "198.51.100.1"}
	b.mu.Lock()
	b.replan()
	b.mu.Unlock()
	if taskByID(b, "isp:a", "a1") == nil {
		t.Fatal("isp check not planned")
	}
	if h := b.hist["isp:a|a1"]; h == nil || !h.EverOK || len(h.Ring) != 1 {
		t.Fatalf("history not carried over: %+v", h)
	}
	if b.hist["x:ISP gateway|a1"] != nil {
		t.Fatal("old history still there")
	}
}

// a check that keeps its id but measures in another way starts afresh (old results mean nothing)
func TestChangedKindRestartsHistory(t *testing.T) {
	b, _ := testBrain(t)
	b.Results("a1", []checks.Result{{Check: "pub:c", Time: time.Now(), Sent: 5, Received: 5, Med: 3}})
	b.topo.Site("c").PublicCheck = "tcp 443"
	b.mu.Lock()
	b.replan()
	b.mu.Unlock()
	if b.hist["pub:c|a1"] != nil {
		t.Fatal("ping history kept for a tcp check")
	}
}

// ping to a public address that never answers moves on to TCP 443; a mode that worked is remembered
func TestPublicModeLearned(t *testing.T) {
	b, _ := testBrain(t)
	now := time.Now()
	for i := 0; i < 10; i++ {
		feed(b, now.Add(time.Duration(i)*time.Minute), func(tk *Task) bool { return tk.ID == "pub:c" })
	}
	b.Evaluate(t.Context(), now.Add(10*time.Minute))
	if tk := taskByID(b, "pub:c", "a1"); tk == nil || tk.Spec.Kind != checks.TCP || tk.Spec.Port != 443 {
		t.Fatalf("want tcp 443 after 10 unanswered pings, got %+v", tk)
	}
	if b.pubMode["c"] != "tcp 443" {
		t.Fatalf("mode not stored: %v", b.pubMode)
	}
	for i := 0; i < 3; i++ {
		feed(b, now.Add(time.Duration(11+i)*time.Minute), func(*Task) bool { return false })
	}
	b.Evaluate(t.Context(), now.Add(14*time.Minute))
	if b.pubMode["c"] != "tcp 443" || b.pubMode["a"] != "ping" {
		t.Fatalf("working modes not remembered: %v", b.pubMode)
	}
}

// a backend that never answers the probe while the service works end to end is dropped
func TestUnreachableBackendDropped(t *testing.T) {
	b, _ := testBrain(t)
	now := time.Now()
	key := ""
	for k, tk := range b.tasks {
		if tk.Kind == KBackend && tk.Service == "pbx.example.com" {
			key = k
		}
	}
	if key == "" {
		t.Fatal("no pbx backend check")
	}
	for i := 0; i < ringSize; i++ {
		feed(b, now.Add(time.Duration(i)*time.Minute), func(tk *Task) bool { return tk.Kind == KBackend && tk.Service == "pbx.example.com" })
	}
	b.Evaluate(t.Context(), now.Add(ringSize*time.Minute))
	if b.tasks[key] != nil || !strings.Contains(b.skip[key], "end to end") {
		t.Fatalf("backend still checked (skip %q)", b.skip[key])
	}
	if len(b.problems) != 0 {
		t.Fatalf("no problem expected, got %v", b.problems)
	}
}

func TestNextHop(t *testing.T) {
	for in, want := range map[string]string{
		"http://10.9.8.5:3000/start":                             "10.9.8.5:3000",
		"https://10.9.8.6/x;weight=2, http://10.9.8.7:80;backup": "10.9.8.6:443",
		"http://apps.lan":                                        "apps.lan:80",
	} {
		b, ok := nextHop(in)
		if got := b.Addr + ":" + itoa(b.Port); !ok || got != want {
			t.Errorf("%s: got %s", in, got)
		}
	}
}

func itoa(i int) string { return strconv.Itoa(i) }

// a provider router that never answers pings is marked, so the next hop of the traceroutes is used
func TestSilentProviderRouter(t *testing.T) {
	b, _ := testBrain(t)
	b.topo.ISP = map[string]string{"b": "198.51.100.9"}
	b.mu.Lock()
	b.replan()
	b.mu.Unlock()
	now := time.Now()
	for i := 0; i < ringSize; i++ {
		feed(b, now.Add(time.Duration(i)*time.Minute), func(tk *Task) bool { return tk.Kind == KISP })
	}
	b.Evaluate(t.Context(), now.Add(ringSize*time.Minute))
	if !b.noEcho["198.51.100.9"] {
		t.Fatal("silent router not marked")
	}
	if len(b.problems) != 0 {
		t.Fatalf("no problem expected, got %v", b.problems)
	}
}

// an extra check that never works from one probe but works from the others is dropped for that probe only
func TestExtraUnreachableFromOneProbe(t *testing.T) {
	b, _ := testBrain(t)
	b.topo.Extras = []Extra{{Name: "Mail SMTP", Kind: checks.TCP, Target: "mx.example.com", Port: 25, At: "a", From: "outside"}}
	b.mu.Lock()
	b.replan()
	b.mu.Unlock()
	if taskByID(b, "x:Mail SMTP", "v1") == nil || taskByID(b, "x:Mail SMTP", "b1") == nil {
		t.Fatal("not planned from outside")
	}
	now := time.Now()
	for i := 0; i < ringSize; i++ {
		feed(b, now.Add(time.Duration(i)*time.Minute), func(tk *Task) bool { return tk.ID == "x:Mail SMTP" && tk.Probe == "v1" })
	}
	b.Evaluate(t.Context(), now.Add(ringSize*time.Minute))
	if taskByID(b, "x:Mail SMTP", "v1") != nil || taskByID(b, "x:Mail SMTP", "b1") == nil {
		t.Fatalf("want it dropped for v1 only: %v", b.skip)
	}
}

// the provider router comes from the first three public hops only, skips silent ones, never the destination
func TestProviderRouterChoice(t *testing.T) {
	b, _ := testBrain(t)
	hops := []checks.Hop{{IP: "10.20.0.1"}, {IP: "198.51.100.9"}, {IP: "198.51.100.10"}, {IP: "198.51.100.11"}, {IP: "198.51.100.12"}, {IP: "192.0.2.1"}}
	b.routes["tr:anchor:192.0.2.1|b1"] = []RouteEntry{{First: time.Now(), Last: time.Now(), Hops: hops}}
	if got := b.providerRouters(b.topo)["b"]; got != "198.51.100.9" {
		t.Fatalf("first public hop: got %q", got)
	}
	b.noEcho["198.51.100.9"] = true
	if got := b.providerRouters(b.topo)["b"]; got != "198.51.100.10" {
		t.Fatalf("next hop: got %q", got)
	}
	b.noEcho["198.51.100.10"], b.noEcho["198.51.100.11"] = true, true
	if got, ok := b.providerRouters(b.topo)["b"]; ok {
		t.Fatalf("beyond three public hops is not the provider: got %q", got)
	}
}

// the provider router is on every route out: a hop on one route only is a backbone router toward that destination;
// when the shared ones don't answer pings there is no provider-router check
func TestProviderRouterShared(t *testing.T) {
	b, _ := testBrain(t)
	now := time.Now()
	b.routes["tr:anchor:192.0.2.1|b1"] = []RouteEntry{{First: now, Last: now, Hops: []checks.Hop{{IP: "10.20.0.1"}, {IP: "198.51.100.9"}, {IP: "198.51.100.20"}, {IP: "192.0.2.1"}}}}
	b.routes["tr:anchor:192.0.2.2|b1"] = []RouteEntry{{First: now, Last: now, Hops: []checks.Hop{{IP: "10.20.0.1"}, {IP: "198.51.100.9"}, {IP: "198.51.100.30"}, {IP: "192.0.2.2"}}}}
	if got := b.providerRouters(b.topo)["b"]; got != "198.51.100.9" {
		t.Fatalf("shared first hop: got %q", got)
	}
	b.noEcho["198.51.100.9"] = true
	if got, ok := b.providerRouters(b.topo)["b"]; ok {
		t.Fatalf("hops on one route only are no provider router: got %q", got)
	}
	b.routes["tr:anchor:192.0.2.2|b1"] = []RouteEntry{{First: now, Last: now, Hops: []checks.Hop{{IP: "10.20.0.1"}, {IP: "198.51.100.9"}, {IP: "198.51.100.20"}, {IP: "198.51.100.40"}, {IP: "192.0.2.2"}}}}
	if got := b.providerRouters(b.topo)["b"]; got != "198.51.100.20" {
		t.Fatalf("next shared hop: got %q", got)
	}
}

// a check that keeps its id but gets another target starts afresh (no cascade through a route's routers)
func TestChangedTargetRestartsHistory(t *testing.T) {
	b, _ := testBrain(t)
	b.topo.ISP = map[string]string{"b": "198.51.100.9"}
	b.mu.Lock()
	b.replan()
	b.mu.Unlock()
	b.Results("b1", []checks.Result{{Check: "isp:b", Time: time.Now(), Sent: 5, Error: "no reply"}})
	b.topo.ISP = map[string]string{"b": "198.51.100.10"}
	b.mu.Lock()
	b.replan()
	b.mu.Unlock()
	if b.hist["isp:b|b1"] != nil {
		t.Fatal("results of another router kept")
	}
}

// a provider router that stops answering while the internet works raises nothing
func TestSilentProviderRouterWhileInternetWorks(t *testing.T) {
	b, n := testBrain(t)
	b.topo.ISP = map[string]string{"b": "198.51.100.9"}
	b.mu.Lock()
	b.replan()
	b.mu.Unlock()
	now := time.Now()
	for i := 0; i < 5; i++ {
		feed(b, now.Add(time.Duration(i)*time.Minute), func(*Task) bool { return false })
	}
	for i := 5; i < 20; i++ {
		at := now.Add(time.Duration(i) * time.Minute)
		feed(b, at, func(tk *Task) bool { return tk.Kind == KISP })
		b.Evaluate(t.Context(), at.Add(10*time.Second))
	}
	if v := b.verdicts["isp:b|b1"]; v.State != Unknown {
		t.Fatalf("want no vote, got %+v", v)
	}
	if len(b.problems) != 0 || len(n.msgs) != 0 {
		t.Fatalf("no problem expected: %v %v", b.problems, n.msgs)
	}
}
