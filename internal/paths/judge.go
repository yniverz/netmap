package paths

import (
	"math"
	"sort"
	"time"

	"github.com/yniverz/netmap/internal/checks"
)

// Path states.
const (
	Unknown  = "unknown"  // no recent result
	Unproven = "unproven" // never answered: no evidence either way
	OK       = "ok"
	Degraded = "degraded"
	Down     = "down"
	Off      = "off"
)

const ringSize = 30

type obs struct {
	T      time.Time `json:"t"`
	OK     bool      `json:"ok"`
	Med    float64   `json:"med"`
	Sent   int       `json:"sent"`
	Recv   int       `json:"recv"`
	Status int       `json:"status,omitempty"`
	Err    string    `json:"err,omitempty"`
}

// history of one (check, probe).
type history struct {
	Ring     []obs   `json:"ring"`
	EverOK   bool    `json:"ever_ok"`
	Base     float64 `json:"base"`      // normal median latency (ms), 0 = not known yet
	BaseLoss float64 `json:"base_loss"` // normal loss fraction
	// Spread: how much the median normally moves (robust standard deviation of the per-period medians, ms)
	Spread float64   `json:"spread,omitempty"`
	BaseAt time.Time `json:"base_at,omitzero"`
	Cert   time.Time `json:"cert,omitzero"`
}

func (h *history) add(r checks.Result) {
	o := obs{T: r.Time, OK: r.Received > 0 && r.Error == "", Med: r.Med, Sent: r.Sent, Recv: r.Received, Status: r.Status, Err: r.Error}
	if o.Sent == 0 {
		o.Sent = 1
	}
	if o.OK {
		h.EverOK = true
	}
	if !r.CertExpiry.IsZero() {
		h.Cert = r.CertExpiry
	}
	// keep in time order (buffered results of a probe may arrive late)
	i := sort.Search(len(h.Ring), func(i int) bool { return h.Ring[i].T.After(o.T) })
	h.Ring = append(h.Ring, obs{})
	copy(h.Ring[i+1:], h.Ring[i:])
	h.Ring[i] = o
	if len(h.Ring) > ringSize {
		h.Ring = h.Ring[len(h.Ring)-ringSize:]
	}
}

// Verdict is the judgement of one path right now.
type Verdict struct {
	State   string `json:"state"`
	Loss    int    `json:"loss"`    // +1 high, -1 normal, 0 no vote
	Latency int    `json:"latency"` // +1 high, -1 normal, 0 no vote
	// LatBig: high by the coarse rule (30 % + a few ms) – a jump, not just a small level shift
	LatBig bool    `json:"lat_big,omitempty"`
	Spread float64 `json:"spread,omitempty"`
	// Tol: how small a shift this path can see (ms) – a path that looks normal rules a component out only for shifts
	// bigger than this (an HTTP check is blind to +5 ms, a steady ping is not)
	Tol     float64   `json:"tol,omitempty"`
	LossPct float64   `json:"loss_pct"`
	Med     float64   `json:"med"`
	Base    float64   `json:"base"`
	Last    time.Time `json:"last,omitzero"`
	Err     string    `json:"err,omitempty"`
	// FineSince: when the path last came back from being down (zero: not down as far as its results go back) – a
	// path fine only since then can't rule a component out for another path that failed before
	FineSince time.Time `json:"-"`
}

// margins per check kind: a jump is above base*hiF+hiA; a level shift is above base + max(floor, 4×spread)
func margins(kind string) (hiF, hiA, floor float64) {
	switch kind {
	case checks.Ping:
		return 1.3, 3, 1.5
	case checks.TCP:
		return 1.3, 5, 3
	default:
		return 1.5, 50, 30
	}
}

func (h *history) judge(kind string, interval int, now time.Time) Verdict {
	v := Verdict{State: Unknown, Base: h.Base, Spread: h.Spread}
	n := len(h.Ring)
	if n == 0 {
		return v
	}
	last := h.Ring[n-1]
	v.Last, v.Err = last.T, last.Err
	if now.Sub(last.T) > time.Duration(3*interval+60)*time.Second {
		return v
	}
	if !h.EverOK {
		v.State = Unproven
		return v
	}
	need := 2
	if interval > 120 {
		need = 1
	}
	down := n >= need
	for i := n - need; down && i < n; i++ {
		down = !h.Ring[i].OK
	}
	if down {
		v.State = Down
		return v
	}
	v.State = OK
	for i := n - 1; i >= need; i-- { // the newest run of `need` failures before the results since
		run := true
		for j := i - need; run && j < i; j++ {
			run = !h.Ring[j].OK
		}
		if run {
			v.FineSince = h.Ring[i].T
			break
		}
	}
	// loss over the last 15 results (multi-packet checks only)
	sent, lost := 0, 0
	for i := max(0, n-15); i < n; i++ {
		// partial loss only: results without any answer are outages (judged as down), not loss
		if h.Ring[i].Sent > 1 && h.Ring[i].Recv > 0 {
			sent += h.Ring[i].Sent
			lost += h.Ring[i].Sent - h.Ring[i].Recv
		}
	}
	recent := false // loss still going on: one of the last 5 results lost something
	for i := max(0, n-5); i < n; i++ {
		recent = recent || h.Ring[i].Recv > 0 && h.Ring[i].Recv < h.Ring[i].Sent
	}
	if sent >= 20 {
		v.LossPct = float64(lost) / float64(sent) * 100
		switch frac := float64(lost) / float64(sent); {
		case lost >= 2 && frac-h.BaseLoss >= 0.02 && recent:
			v.Loss = 1
		case frac < h.BaseLoss+0.005:
			v.Loss = -1
		}
	}
	// latency: median of the last 5 answered results against the normal level
	var meds []float64
	for i := n - 1; i >= 0 && len(meds) < 5; i-- {
		if h.Ring[i].OK {
			meds = append(meds, h.Ring[i].Med)
		}
	}
	if len(meds) >= 3 {
		sort.Float64s(meds)
		v.Med = meds[len(meds)/2]
		if h.Base > 0 {
			hiF, hiA, floor := margins(kind)
			v.Tol = max(floor/2, 2*h.Spread)
			switch {
			case v.Med > h.Base*hiF+hiA:
				v.Latency, v.LatBig = 1, true
			case v.Med > h.Base+max(floor, 4*h.Spread):
				v.Latency = 1 // a level shift: small but clear for this path (it is normally steady)
			case v.Med < h.Base+max(floor/2, 2*h.Spread):
				v.Latency = -1
			}
		}
	}
	if v.Loss > 0 || v.Latency > 0 {
		v.State = Degraded
	}
	return v
}

// baseline: median of the per-period medians (outages left out), their robust spread (1.4826 × the median
// absolute deviation) and the usual loss; needs 60+ points.
func baseline(meds, losses []float64) (base, spread, loss float64, ok bool) {
	if len(meds) < 60 {
		return 0, 0, 0, false
	}
	sort.Float64s(meds)
	base = meds[len(meds)/2]
	dev := make([]float64, len(meds))
	for i, m := range meds {
		dev[i] = math.Abs(m - base)
	}
	sort.Float64s(dev)
	spread = 1.4826 * dev[len(dev)/2]
	sort.Float64s(losses)
	// the usual loss: the 75th percentile of the per-period loss (single bad periods don't raise it)
	loss = losses[int(math.Min(float64(len(losses)-1), float64(len(losses))*0.75))]
	return base, spread, loss, true
}
