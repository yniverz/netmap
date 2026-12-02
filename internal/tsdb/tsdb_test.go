package tsdb

import (
	"math"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestAddRead(t *testing.T) {
	p := filepath.Join(t.TempDir(), "s.ts")
	s, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	base := time.Now().Add(-30 * time.Minute).Truncate(time.Minute)
	// minute 0: two samples; minute 1: one total loss
	s.Add(Sample{Time: base.Add(5 * time.Second), OK: true, Min: 10, Med: 12, Max: 20})
	s.Add(Sample{Time: base.Add(35 * time.Second), OK: true, Min: 8, Med: 14, Max: 15, Loss: 0.2})
	s.Add(Sample{Time: base.Add(65 * time.Second), Loss: 1})
	pts, step, err := s.Read(base.Add(-time.Minute), base.Add(3*time.Minute))
	if err != nil || step != time.Minute || len(pts) != 2 {
		t.Fatalf("read: %v step=%v pts=%+v", err, step, pts)
	}
	a := pts[0]
	if a.Min != 8 || a.Max != 20 || a.Med != 13 || a.N != 2 || math.Abs(a.Loss-0.1) > 1e-6 {
		t.Errorf("minute 0 = %+v", a)
	}
	if b := pts[1]; b.NOK != 0 || b.Loss != 1 {
		t.Errorf("minute 1 = %+v", b)
	}
	s.Close()
	// reopen keeps data; the 5-min tier aggregated all three
	s, err = Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	pts, step, _ = s.Read(base.Add(-72*time.Hour), base.Add(time.Hour))
	if step != 5*time.Minute || len(pts) == 0 {
		t.Fatalf("5-min tier: step=%v pts=%d", step, len(pts))
	}
	tot := 0
	for _, x := range pts {
		tot += x.N
	}
	if tot != 3 {
		t.Errorf("5-min tier should hold the 3 samples, got %d", tot)
	}
	fi, _ := os.Stat(p)
	if fi.Size() < 2_000_000 {
		t.Errorf("file should have its full fixed size, got %d", fi.Size())
	}
	// wrap-around: a sample exactly one ring later replaces the old slot
	s.Add(Sample{Time: base.Add(5*time.Second + 2880*time.Minute), OK: true, Min: 1, Med: 1, Max: 1})
	pts, _, _ = s.Read(base.Add(-time.Minute), base.Add(time.Minute))
	for _, x := range pts {
		if x.Time.Equal(base) {
			t.Errorf("old slot should not be returned after the ring wrapped: %+v", x)
		}
	}
}

func TestBadFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "x.ts")
	os.WriteFile(p, []byte("not a series file at all, really not"), 0o600)
	if _, err := Open(p); err == nil {
		t.Fatal("should refuse a foreign file")
	}
}

func TestWrapReadAndAvailability(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "w.ts"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	now := time.Now().Truncate(time.Minute)
	// 10 minutes ending now: 8 OK, 2 total loss – crosses whatever ring position "now" has
	for i := 0; i < 10; i++ {
		ok := i != 3 && i != 7
		s.Add(Sample{Time: now.Add(-time.Duration(9-i) * time.Minute), OK: ok, Min: 1, Med: 2, Max: 3, Loss: map[bool]float64{true: 0, false: 1}[ok]})
	}
	pts, _, _ := s.Read(now.Add(-time.Hour), now.Add(time.Minute))
	if len(pts) != 10 {
		t.Fatalf("points = %d", len(pts))
	}
	a, n, _ := s.Availability(now.Add(-time.Hour), now.Add(time.Minute))
	if n != 10 || a != 0.8 {
		t.Errorf("availability = %v over %d", a, n)
	}
}
