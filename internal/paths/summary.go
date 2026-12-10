package paths

import (
	"math"
	"sort"
	"time"

	"github.com/yniverz/netmap/internal/tsdb"
)

// Summary is the last 24 hours of one path in brief, for the check list: a sparkline of
// SparkN medians (ms; -1 = no answer at all in that slot, -2 = no data)
// and the share of measurements that got an answer.
type Summary struct {
	Spark []float64 `json:"spark"`
	Up    float64   `json:"up"` // 0..1, -1 = no data
}

// SparkN slots of 30 minutes = 24 hours.
const SparkN = 48

// Summaries returns the summary of every check, cached for a minute (it reads every series).
func (b *Brain) Summaries(now time.Time) map[string]Summary {
	b.sumMu.Lock()
	defer b.sumMu.Unlock()
	if b.sums != nil && now.Sub(b.sumsAt) < time.Minute {
		return b.sums
	}
	b.mu.Lock()
	keys := make([]string, 0, len(b.tasks))
	for k, tk := range b.tasks {
		if !tk.Trace {
			keys = append(keys, k)
		}
	}
	series := make(map[string]*tsdb.Series, len(keys))
	for _, k := range keys {
		if s := b.seriesFor(k); s != nil {
			series[k] = s
		}
	}
	b.mu.Unlock()
	out := make(map[string]Summary, len(series))
	from := now.Add(-24 * time.Hour)
	slot := 24 * time.Hour / SparkN
	for k, s := range series {
		pts, _, err := s.Read(from, now)
		if err != nil {
			continue
		}
		out[k] = summarize(pts, from, slot)
	}
	b.sums, b.sumsAt = out, now
	return out
}

func summarize(pts []tsdb.Point, from time.Time, slot time.Duration) Summary {
	meds := make([][]float64, SparkN)
	seen := make([]bool, SparkN)
	var n, ok int
	for _, p := range pts {
		i := int(p.Time.Sub(from) / slot)
		if i < 0 || i >= SparkN {
			continue
		}
		seen[i] = true
		n += p.N
		ok += p.NOK
		if p.NOK > 0 {
			meds[i] = append(meds[i], p.Med)
		}
	}
	sm := Summary{Spark: make([]float64, SparkN), Up: -1}
	if n > 0 {
		sm.Up = float64(ok) / float64(n)
	}
	for i := range sm.Spark {
		switch {
		case !seen[i]:
			sm.Spark[i] = -2
		case len(meds[i]) == 0:
			sm.Spark[i] = -1
		default:
			m := meds[i]
			sort.Float64s(m)
			v := m[len(m)/2]
			if len(m)%2 == 0 {
				v = (m[len(m)/2-1] + m[len(m)/2]) / 2
			}
			sm.Spark[i] = math.Round(v*100) / 100
		}
	}
	return sm
}

// Availability of one path over the usual windows (share of measurements with an answer; -1 = no data).
func (b *Brain) Availability(key string, now time.Time) map[string]float64 {
	b.mu.Lock()
	s := b.seriesFor(key)
	b.mu.Unlock()
	out := map[string]float64{}
	if s == nil {
		return out
	}
	for name, d := range map[string]time.Duration{"1d": 24 * time.Hour, "7d": 7 * 24 * time.Hour, "30d": 30 * 24 * time.Hour} {
		v, n, err := s.Availability(now.Add(-d), now)
		if err != nil || n == 0 {
			out[name] = -1
			continue
		}
		out[name] = v
	}
	return out
}
