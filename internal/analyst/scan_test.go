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

// incidents outside events: each is its own unit, analysed once it has settled
func TestScanSingleIncidents(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC().Truncate(time.Minute)
	ev := func(min int, check, kind string, problem bool) monitor.Event {
		return monitor.Event{Time: now.Add(time.Duration(min) * time.Minute), Check: check, By: "server", Name: check, Kind: kind, Problem: problem}
	}
	writeEvents(t, dir, []monitor.Event{
		ev(-200, "ping:old", monitor.EvDown, true), ev(-195, "ping:old", monitor.EvUp, false), // before the analyst existed
		ev(-60, "ping:a", monitor.EvDown, true), ev(-55, "ping:a", monitor.EvUp, false),
		ev(-20, "ping:c", monitor.EvLoss, true), ev(-18, "ping:c", monitor.EvLossOK, false),
		ev(-3, "ping:d", monitor.EvDown, true), ev(-2, "ping:d", monitor.EvUp, false), // not settled yet
		ev(-30, "ping:e", monitor.EvRoute, true), // route changes are not analysed
	})
	mon := monitor.New(monitor.Config{DataDir: dir})
	state, _ := json.Marshal(map[string]any{"since": now.Add(-3 * time.Hour)})
	os.WriteFile(filepath.Join(dir, "analyses.json"), state, 0o600)
	a, err := New(Config{DataDir: dir, Monitor: mon, Backends: []Backend{&Remote{ID: "claude"}}, Auto: true})
	if err != nil {
		t.Fatal(err)
	}
	a.scan(now)
	if n := len(a.Jobs(0)); n != 2 {
		t.Fatalf("want 2 jobs (a, c), got %d: %+v", n, a.Jobs(0))
	}
	a.scan(now)
	if n := len(a.Jobs(0)); n != 2 {
		t.Fatalf("rescan queued again: %d", n)
	}
	a.scan(now.Add(10 * time.Minute)) // d has settled now
	if n := len(a.Jobs(0)); n != 3 {
		t.Fatalf("settled incident not queued: %d", n)
	}
}

// an event is one unit: it waits until the whole event is over, gets an interim analysis when it runs long and a
// final one at the end, and is analysed again when it grew afterwards
func TestPlanUnitsEvent(t *testing.T) {
	cfg := Config{Kinds: DefaultKinds, OpenAfter: 15 * time.Minute, SettleAfter: 5 * time.Minute}
	t0 := time.Date(2026, 1, 1, 4, 0, 0, 0, time.UTC)
	at := func(m int) time.Time { return t0.Add(time.Duration(m) * time.Minute) }
	in := func(check, kind string, start, end int, open bool) monitor.Incident {
		x := monitor.Incident{Check: check, By: "server", Name: check, Kind: kind, Start: at(start), Event: "ev-1", Open: open}
		if !open {
			x.End = at(end)
		}
		return x
	}
	since := at(-60)
	mk := func(open bool, end int, members ...monitor.Incident) monitor.Incidents {
		e := monitor.EventInfo{ID: "ev-1", Start: at(0), Open: open}
		if !open {
			e.End = at(end)
		}
		var cur, past []monitor.Incident
		for _, m := range members {
			if m.Open {
				cur = append(cur, m)
			} else {
				past = append(past, m)
			}
		}
		return monitor.Incidents{Current: cur, Past: past, Events: map[string]monitor.EventInfo{"ev-1": e}}
	}
	var jobs []*Job
	apply := func(now int, incs monitor.Incidents) []*Job {
		add := planUnits(incs, jobs, since, at(now), cfg)
		for i, j := range add {
			j.ID = "j" + string(rune('a'+len(jobs)+i))
		}
		jobs = append(jobs, add...)
		return add
	}
	// two members ended, the event still open through a third one: nothing before 15 min
	running := mk(true, 0, in("ping:a", monitor.EvDown, 0, 3, false), in("ping:b", monitor.EvDown, 1, 4, false), in("pub:x", monitor.EvDown, 0, 0, true))
	if add := apply(10, running); len(add) != 0 {
		t.Fatalf("queued too early: %+v", add)
	}
	add := apply(16, running)
	if len(add) != 1 || !add[0].Interim || add[0].Unit != "ev:ev-1" || len(add[0].Incidents) != 3 {
		t.Fatalf("want one interim job for the whole event, got %+v", add)
	}
	jobs[0].Status = "done"
	over := mk(false, 30, in("ping:a", monitor.EvDown, 0, 3, false), in("ping:b", monitor.EvDown, 1, 4, false), in("pub:x", monitor.EvDown, 0, 30, false))
	if add := apply(33, over); len(add) != 0 {
		t.Fatalf("final before the event settled: %+v", add)
	}
	add = apply(36, over)
	if len(add) != 1 || add[0].Interim || add[0].FinalOf != jobs[0].ID {
		t.Fatalf("want the final analysis, got %+v", add)
	}
	jobs[1].Status = "done"
	if add := apply(50, over); len(add) != 0 {
		t.Fatalf("nothing new, nothing to do: %+v", add)
	}
	grown := mk(false, 60, in("ping:a", monitor.EvDown, 0, 3, false), in("ping:b", monitor.EvDown, 1, 4, false),
		in("pub:x", monitor.EvDown, 0, 30, false), in("ping:c", monitor.EvLoss, 55, 60, false))
	if add := apply(66, grown); len(add) != 1 || len(add[0].Incidents) != 4 {
		t.Fatalf("grown event not analysed again: %+v", add)
	}
	jobs[2].Status = "done"
	more := mk(false, 90, append(grown.Past, in("ping:d", monitor.EvLoss, 85, 90, false))...)
	if add := apply(99, more); len(add) != 0 {
		t.Fatalf("at most %d analyses per event: %+v", maxJobsPerUnit, add)
	}
}
