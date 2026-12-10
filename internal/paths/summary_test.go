package paths

import (
	"testing"
	"time"

	"github.com/yniverz/netmap/internal/tsdb"
)

func TestSummarize(t *testing.T) {
	from := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	slot := 30 * time.Minute
	pts := []tsdb.Point{
		{Time: from.Add(1 * time.Minute), Med: 10, N: 1, NOK: 1},
		{Time: from.Add(2 * time.Minute), Med: 20, N: 1, NOK: 1},
		{Time: from.Add(31 * time.Minute), N: 1},                // no answer
		{Time: from.Add(25 * time.Hour), Med: 99, N: 1, NOK: 1}, // outside
	}
	s := summarize(pts, from, slot)
	if len(s.Spark) != SparkN || s.Spark[0] != 15 || s.Spark[1] != -1 || s.Spark[2] != -2 {
		t.Fatalf("spark %v", s.Spark[:3])
	}
	if s.Up < 0.66 || s.Up > 0.67 {
		t.Fatalf("up %v", s.Up)
	}
	if e := summarize(nil, from, slot); e.Up != -1 {
		t.Fatalf("empty up %v", e.Up)
	}
}
