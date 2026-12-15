package paths

import (
	"slices"
	"testing"
	"time"
)

// a steady half hour, then every path through site B's uplink 50 ms slower: B's quality series shows the delay
// above normal and the share of paths not fine; other sites stay clean
func TestSiteQuality(t *testing.T) {
	b, _ := testCore(t)
	now := time.Now().Truncate(time.Minute)
	slow := func(tk *Task) bool { return slices.Contains(tk.Path, "uplink:b") }
	for i := 40; i >= 1; i-- {
		at := now.Add(-time.Duration(i) * time.Minute)
		feedMed(b, at, func(tk *Task) float64 {
			if i <= 5 && slow(tk) {
				return 60
			}
			return 10
		})
	}
	q := b.SiteQuality("b", ScopeAll, time.Hour, now)
	if q.Paths == 0 || q.Scopes[ScopeAll] != q.Paths || q.Scopes[ScopeIn]+q.Scopes[ScopeOut]+q.Scopes[ScopeInside] != q.Paths {
		t.Fatalf("paths %d scopes %v", q.Paths, q.Scopes)
	}
	if len(q.Points) < 30 {
		t.Fatalf("points %d", len(q.Points))
	}
	first, last := q.Points[0], q.Points[len(q.Points)-1]
	if first.Med != 0 || first.Loss != 0 {
		t.Errorf("steady slot: %+v", first)
	}
	if last.Max < 45 || last.Loss < 0.3 {
		t.Errorf("slow slot: %+v", last)
	}
	if q.Now > 0.7 || q.Quality < 0.8 {
		t.Errorf("quality now %.2f range %.2f", q.Now, q.Quality)
	}
	// a site none of the slow paths touch stays fine (paths from c to b excepted – they pass b's uplink)
	qc := b.SiteQuality("c", ScopeInside, time.Hour, now)
	if qc.Now != 1 {
		t.Errorf("site c inside: now %.2f", qc.Now)
	}
	// cached
	if q2 := b.SiteQuality("b", ScopeAll, time.Hour, now.Add(time.Second)); len(q2.Points) != len(q.Points) {
		t.Error("not cached")
	}
}

func TestQuantile(t *testing.T) {
	s := []float64{0, 10, 20, 30, 40}
	if quantile(s, 0.5) != 20 || quantile(s, 0.1) != 4 || quantile(s, 1) != 40 || quantile([]float64{7}, 0.9) != 7 {
		t.Fatal("quantile")
	}
}

// site b's line gets slow: site a's chart shows it through the paths a → b; with b left out of the other sites'
// timings (rule no_quality on site:b) a's delay stays clean, but b's own chart still shows it, and an outage of b
// still counts as "not fine" in a's chart
func TestSiteQualityLeaveOut(t *testing.T) {
	b, _ := testCore(t)
	now := time.Now().Truncate(time.Minute)
	slowB := func(tk *Task) bool { return tk.From == "b" || slices.Contains(tk.Path, "uplink:b") }
	for i := 40; i >= 1; i-- {
		at := now.Add(-time.Duration(i) * time.Minute)
		feedMed(b, at, func(tk *Task) float64 {
			if i <= 5 && slowB(tk) {
				return 60
			}
			return 10
		})
	}
	worst := func(q SiteQuality) float64 {
		m := 0.0
		for _, p := range q.Points[len(q.Points)-5:] {
			m = max(m, p.Max)
		}
		return m
	}
	before := b.SiteQuality("a", ScopeAll, time.Hour, now)
	if worst(before) < 45 {
		t.Fatalf("fixture: a's chart should see b's slow line, worst %.1f", worst(before))
	}
	b.SetRule("site:b", Rule{NoQuality: true})
	after := b.SiteQuality("a", ScopeAll, time.Hour, now) // SetRule drops the cache
	if worst(after) > 1 || !slices.Equal(after.Without, []string{"b"}) || after.LeftOut {
		t.Fatalf("a without b's timings: worst %.1f, without %v, left out %v", worst(after), after.Without, after.LeftOut)
	}
	if after.Now < before.Now {
		t.Fatalf("b's delay must not make a's paths 'not fine' any more: %.2f → %.2f", before.Now, after.Now)
	}
	own := b.SiteQuality("b", ScopeAll, time.Hour, now)
	if worst(own) < 45 || !own.LeftOut || len(own.Without) != 0 {
		t.Fatalf("b's own chart: worst %.1f, left out %v, without %v", worst(own), own.LeftOut, own.Without)
	}
}
