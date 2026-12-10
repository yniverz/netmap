package paths

import (
	"slices"
	"testing"
	"time"
)

// a steady half hour, then every path through site B's uplink 50 ms slower: B's quality series shows the delay
// above normal and the share of paths not fine; other sites stay clean
func TestSiteQuality(t *testing.T) {
	b, _ := testBrain(t)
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
