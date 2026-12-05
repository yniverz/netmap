package monitor

import (
	"github.com/yniverz/netmap/internal/checks"
	"math"
	"time"
)

// CheckOverview is one row of the monitoring view.
type CheckOverview struct {
	CheckStatus
	Spark []float64          `json:"spark"` // 5-min medians of the last 3 h (-1 = no answer, null-ish gaps = -2)
	Avail map[string]float64 `json:"avail"` // "1d" / "7d" / "30d" -> 0..1 (-1 = no data)
}

// Overview is everything the monitoring view's first screen needs.
type Overview struct {
	Checks    []CheckOverview      `json:"checks"`
	Counts    map[string]int       `json:"counts"`
	Events    []Event              `json:"events"`
	Incidents Incidents            `json:"incidents"` // current + the latest 15 past
	Notify    NotifyStatus         `json:"notify"`
	Probes    map[string]time.Time `json:"probes"`
	DNS       []string             `json:"dns,omitempty"` // public resolvers the checks use (NETMAP_DNS)
	Unchecked []Unchecked          `json:"unchecked,omitempty"`
}

type availCache struct {
	at   time.Time
	vals map[string]float64
}

// Overview builds the rows (availability is cached for 5 minutes per check).
func (m *Monitor) Overview() Overview {
	st := m.Status()
	ov := Overview{Checks: []CheckOverview{}, Counts: map[string]int{}, Events: m.Events("", 20, 0), Incidents: m.Incidents("", 15, time.Time{}), DNS: checks.DNSServers(), Notify: m.NotifyStatus(), Probes: st.Probes, Unchecked: st.Unchecked}
	now := time.Now()
	for _, cs := range st.Checks {
		if !cs.Mirror { // the tiles count netmap's own view; mirrors are switched to in the UI
			ov.Counts[cs.State]++
		}
		row := CheckOverview{CheckStatus: cs}
		k := key{cs.ID, cs.By}
		m.mu.Lock()
		s := m.seriesFor(k)
		ac := m.avail[k]
		m.mu.Unlock()
		if s != nil {
			// sparkline: 36 buckets of 5 minutes
			row.Spark = make([]float64, 36)
			for i := range row.Spark {
				row.Spark[i] = -2
			}
			start := now.Add(-3 * time.Hour)
			if pts, _, err := s.Read(start, now); err == nil {
				sum := make([]float64, 36)
				cnt := make([]int, 36)
				miss := make([]int, 36)
				for _, p := range pts {
					b := int(p.Time.Sub(start) / (5 * time.Minute))
					if b < 0 || b >= 36 {
						continue
					}
					if p.NOK > 0 {
						sum[b] += p.Med
						cnt[b]++
					} else {
						miss[b]++
					}
				}
				for i := range row.Spark {
					switch {
					case cnt[i] > 0:
						row.Spark[i] = math.Round(sum[i]/float64(cnt[i])*10) / 10
					case miss[i] > 0:
						row.Spark[i] = -1
					}
				}
			}
			if ac == nil || now.Sub(ac.at) > 5*time.Minute {
				ac = &availCache{at: now, vals: map[string]float64{}}
				for name, d := range map[string]time.Duration{"1d": 24 * time.Hour, "7d": 7 * 24 * time.Hour, "30d": 30 * 24 * time.Hour} {
					if a, n, err := s.Availability(now.Add(-d), now); err == nil && n > 0 {
						ac.vals[name] = math.Round(a*100000) / 100000
					} else {
						ac.vals[name] = -1
					}
				}
				m.mu.Lock()
				m.avail[k] = ac
				m.mu.Unlock()
			}
			row.Avail = ac.vals
		}
		ov.Checks = append(ov.Checks, row)
	}
	return ov
}
