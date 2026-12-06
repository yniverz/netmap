package analyst

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/yniverz/netmap/internal/monitor"
)

func writeEvents(t *testing.T, dir string, evs []monitor.Event) {
	f, err := os.Create(filepath.Join(dir, "events.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	for i, e := range evs {
		e.ID = int64(i + 1)
		b, _ := json.Marshal(e)
		f.Write(append(b, '\n'))
	}
	f.Close()
}

func TestScanClustersAndSettles(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC().Truncate(time.Minute)
	since := now.Add(-3 * time.Hour)
	ev := func(min int, check, kind string, problem bool) monitor.Event {
		return monitor.Event{Time: now.Add(time.Duration(min) * time.Minute), Check: check, By: "server", Name: check, Kind: kind, Problem: problem}
	}
	writeEvents(t, dir, []monitor.Event{
		ev(-200, "ping:old", monitor.EvDown, true), ev(-195, "ping:old", monitor.EvUp, false), // before the analyst existed
		ev(-60, "ping:a", monitor.EvDown, true), ev(-55, "ping:a", monitor.EvUp, false), // one event …
		ev(-50, "ping:b", monitor.EvLatency, true), ev(-45, "ping:b", monitor.EvLatencyOK, false), // … joined (10 min slack)
		ev(-20, "ping:c", monitor.EvLoss, true), ev(-18, "ping:c", monitor.EvLossOK, false), // separate
		ev(-3, "ping:d", monitor.EvDown, true), ev(-2, "ping:d", monitor.EvUp, false), // not settled yet
		ev(-30, "ping:e", monitor.EvRoute, true), // route changes are not analysed
	})
	mon := monitor.New(monitor.Config{DataDir: dir})
	state, _ := json.Marshal(map[string]any{"since": since})
	os.WriteFile(filepath.Join(dir, "analyses.json"), state, 0o600)
	a, err := New(Config{DataDir: dir, Monitor: mon, Backends: []Backend{&Remote{ID: "claude"}}, Auto: true})
	if err != nil {
		t.Fatal(err)
	}
	a.scan(now)
	jobs := a.Jobs(0)
	if len(jobs) != 2 {
		t.Fatalf("want 2 jobs (a+b, c), got %d: %+v", len(jobs), jobs)
	}
	sizes := map[int]bool{}
	for _, j := range jobs {
		sizes[len(j.Incidents)] = true
		if j.Interim {
			t.Errorf("nothing was open: %+v", j)
		}
	}
	if !sizes[2] || !sizes[1] {
		t.Fatalf("clusters %+v", jobs)
	}
	a.scan(now) // nothing new
	if n := len(a.Jobs(0)); n != 2 {
		t.Fatalf("rescan queued again: %d", n)
	}
	a.scan(now.Add(10 * time.Minute)) // d has settled now
	if n := len(a.Jobs(0)); n != 3 {
		t.Fatalf("settled incident not queued: %d", n)
	}
}
