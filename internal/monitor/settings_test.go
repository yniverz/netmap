package monitor

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/yniverz/netmap/internal/checks"
	"github.com/yniverz/netmap/internal/tsdb"
)

func ptr[T any](v T) *T { return &v }

// settings files from before folders and per-checker rules still decode
func TestSettingsOldFormat(t *testing.T) {
	s := defaultSettings()
	if err := json.Unmarshal([]byte(`{"checks":{"ping:a":{"no_anomaly":true,"no_route":true,"latency_min_ms":7,"notify":false}}}`), s); err != nil {
		t.Fatal(err)
	}
	s.sanitize()
	e := s.effective("ping:a", nil, Server)
	if !e.NoAnomaly || !e.NoRoute || e.LatencyMinMs != 7 || e.Notify == nil || *e.Notify {
		t.Fatalf("%+v", e)
	}
}

func TestEffectiveLayers(t *testing.T) {
	s := defaultSettings()
	s.Folders = map[string]*CheckSettings{
		"Site B":       {Rules: Rules{NoAnomaly: ptr(true), LatencyMinMs: 30}},
		"Site B›host1": {By: map[string]*Rules{"probe-b": {NoAnomaly: ptr(false), LatencyMinMs: 3}}},
	}
	s.Checks = map[string]*CheckSettings{"ping:y": {Rules: Rules{NoAnomaly: ptr(false)}}}
	s.sanitize()
	g := []string{"Site B", "host1"}
	if e := s.effective("ping:x", g, Server); !e.NoAnomaly || e.LatencyMinMs != 30 {
		t.Errorf("server inherits the site folder: %+v", e)
	}
	if e := s.effective("ping:x", g, "probe-b"); e.NoAnomaly || e.LatencyMinMs != 3 {
		t.Errorf("the probe's own rule in the host folder wins: %+v", e)
	}
	if e := s.effective("ping:x", []string{"Site B", "host2"}, "probe-b"); !e.NoAnomaly {
		t.Errorf("other host: site folder applies: %+v", e)
	}
	if e := s.effective("ping:y", g, Server); e.NoAnomaly {
		t.Errorf("the check's own setting beats its folders: %+v", e)
	}
	if e := s.effective("ping:x", []string{"Site C"}, Server); e.NoAnomaly || e.LatencyMinMs != 0 {
		t.Errorf("other site untouched: %+v", e)
	}
}

func TestSanitizeDropsEmpty(t *testing.T) {
	s := defaultSettings()
	s.Folders = map[string]*CheckSettings{"A": {By: map[string]*Rules{"p": {}, "": {NoRoute: ptr(true)}}}, "B": nil}
	s.Checks = map[string]*CheckSettings{"c": {Rules: Rules{LatencyMinMs: -4}}}
	s.sanitize()
	if len(s.Folders) != 0 || len(s.Checks) != 0 {
		t.Fatalf("folders %v checks %v", s.Folders, s.Checks)
	}
}

// a folder switch for one checker: netmap's latency alerts off for the site, a probe's stay
func TestFolderLatencyPerRunner(t *testing.T) {
	m, _ := newTest(t)
	m.mu.Lock()
	m.checks["ping:a"].Group = []string{"Site A", "a"}
	m.settings.Folders = map[string]*CheckSettings{"Site A": {By: map[string]*Rules{Server: {NoAnomaly: ptr(true)}}}}
	now := time.Now()
	for _, by := range []string{Server, "probe-a"} {
		s := m.seriesFor(key{"ping:a", by})
		for i := 30; i < 600; i += 5 {
			s.Add(tsdb.Sample{Time: now.Add(-time.Duration(i) * time.Minute), OK: true, Min: 9, Med: 10, Max: 12})
		}
	}
	m.mu.Unlock()
	for _, by := range []string{Server, "probe-a"} {
		for i := 0; i < 4; i++ {
			m.record(checks.Result{Check: "ping:a", Runner: by, Time: now, Sent: 5, Received: 5, Min: 60, Med: 80, Max: 90})
		}
	}
	var got []string
	for _, e := range m.Events("", 100, 0) {
		got = append(got, e.By+":"+e.Kind)
	}
	if len(got) != 1 || got[0] != "probe-a:latency" {
		t.Fatalf("events %v", got)
	}
	m.mu.Lock()
	mu := m.settings.effective("ping:a", []string{"Site A", "a"}, "probe-a")
	m.mu.Unlock()
	if !mu.MuteUntil.IsZero() {
		t.Fatal("not muted")
	}
	if err := m.MuteFolder("Site A", time.Hour); err != nil {
		t.Fatal(err)
	}
	m.mu.Lock()
	notify := m.shouldNotify(Event{Check: "ping:a", By: "probe-a", Kind: EvDown, Problem: true})
	m.mu.Unlock()
	if notify {
		t.Error("a muted folder must silence its checks")
	}
}
