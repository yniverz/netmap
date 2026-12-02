// Package tsdb stores measurement series in fixed-size round-robin files (like RRD/SmokePing):
// one tier per resolution, each slot aggregating the samples of its period. A file never grows.
//
// Tiers: 1 min for 2 days, 5 min for 180 days, 1 h for 5 years, 1 day for 20 years
// (~2.5 MB per series).
package tsdb

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sync"
	"time"
)

type tier struct {
	Period int64 // seconds
	Slots  int64
}

// Tiers are fixed; changing them needs a new file version.
var Tiers = []tier{{60, 2880}, {300, 51840}, {3600, 43800}, {86400, 7300}}

const (
	magic    = "NMTS0001"
	slotSize = 24
	hdrSize  = 64
)

// slot layout: start uint32 (period index), n uint16, nOK uint16, min f32, max f32, sumMed f32, sumLoss f32
type slot struct {
	start           uint32
	n, nOK          uint16
	min, max        float32
	sumMed, sumLoss float32
}

func (s *slot) decode(b []byte) {
	s.start = binary.LittleEndian.Uint32(b[0:])
	s.n = binary.LittleEndian.Uint16(b[4:])
	s.nOK = binary.LittleEndian.Uint16(b[6:])
	s.min = math.Float32frombits(binary.LittleEndian.Uint32(b[8:]))
	s.max = math.Float32frombits(binary.LittleEndian.Uint32(b[12:]))
	s.sumMed = math.Float32frombits(binary.LittleEndian.Uint32(b[16:]))
	s.sumLoss = math.Float32frombits(binary.LittleEndian.Uint32(b[20:]))
}

func (s *slot) encode(b []byte) {
	binary.LittleEndian.PutUint32(b[0:], s.start)
	binary.LittleEndian.PutUint16(b[4:], s.n)
	binary.LittleEndian.PutUint16(b[6:], s.nOK)
	binary.LittleEndian.PutUint32(b[8:], math.Float32bits(s.min))
	binary.LittleEndian.PutUint32(b[12:], math.Float32bits(s.max))
	binary.LittleEndian.PutUint32(b[16:], math.Float32bits(s.sumMed))
	binary.LittleEndian.PutUint32(b[20:], math.Float32bits(s.sumLoss))
}

// Sample is one measurement to add. OK=false means no latency (complete loss).
type Sample struct {
	Time          time.Time
	OK            bool
	Min, Med, Max float64
	Loss          float64
}

// Point is one aggregated period. Med is the mean of the samples' medians.
type Point struct {
	Time time.Time `json:"t"`
	Min  float64   `json:"min"`
	Med  float64   `json:"med"`
	Max  float64   `json:"max"`
	Loss float64   `json:"loss"` // 0..1
	N    int       `json:"n"`
	NOK  int       `json:"ok"`
}

// Series is one open file.
type Series struct {
	mu   sync.Mutex
	f    *os.File
	offs []int64
}

func tierOffsets() ([]int64, int64) {
	offs := make([]int64, len(Tiers))
	off := int64(hdrSize)
	for i, t := range Tiers {
		offs[i] = off
		off += t.Slots * slotSize
	}
	return offs, off
}

// Open opens or creates a series file.
func Open(path string) (*Series, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	offs, size := tierOffsets()
	hdr := make([]byte, hdrSize)
	n, _ := f.ReadAt(hdr, 0)
	if n == 0 {
		copy(hdr, magic)
		if _, err := f.WriteAt(hdr, 0); err != nil {
			f.Close()
			return nil, err
		}
		if err := f.Truncate(size); err != nil { // sparse: unused slots cost nothing
			f.Close()
			return nil, err
		}
	} else if string(hdr[:len(magic)]) != magic {
		f.Close()
		return nil, fmt.Errorf("%s: not a netmap series file", path)
	}
	return &Series{f: f, offs: offs}, nil
}

func (s *Series) Close() error { return s.f.Close() }

// Add merges a sample into every tier.
func (s *Series) Add(x Sample) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	buf := make([]byte, slotSize)
	ts := x.Time.Unix()
	for i, t := range Tiers {
		idx := ts / t.Period
		off := s.offs[i] + (idx%t.Slots)*slotSize
		if _, err := s.f.ReadAt(buf, off); err != nil {
			return err
		}
		var sl slot
		sl.decode(buf)
		if int64(sl.start) != idx || sl.n == 0 {
			sl = slot{start: uint32(idx)}
		}
		if sl.n < math.MaxUint16 {
			sl.n++
			sl.sumLoss += float32(x.Loss)
			if x.OK {
				if sl.nOK == 0 || float32(x.Min) < sl.min {
					sl.min = float32(x.Min)
				}
				if float32(x.Max) > sl.max {
					sl.max = float32(x.Max)
				}
				sl.nOK++
				sl.sumMed += float32(x.Med)
			}
		}
		sl.encode(buf)
		if _, err := s.f.WriteAt(buf, off); err != nil {
			return err
		}
	}
	return nil
}

// Read returns the points between from and to at the finest tier that still covers from.
func (s *Series) Read(from, to time.Time) ([]Point, time.Duration, error) {
	if !to.After(from) {
		return nil, 0, errors.New("empty range")
	}
	now := time.Now()
	ti := len(Tiers) - 1
	for i, t := range Tiers {
		if now.Sub(from) <= time.Duration(t.Period*t.Slots)*time.Second {
			ti = i
			break
		}
	}
	t := Tiers[ti]
	s.mu.Lock()
	defer s.mu.Unlock()
	first, last := from.Unix()/t.Period, to.Unix()/t.Period
	if last-first > t.Slots {
		first = last - t.Slots + 1
	}
	// read the ring in at most two contiguous chunks instead of one syscall per slot
	n := last - first + 1
	buf := make([]byte, n*slotSize)
	start := first % t.Slots
	head := min(n, t.Slots-start)
	if _, err := s.f.ReadAt(buf[:head*slotSize], s.offs[ti]+start*slotSize); err != nil {
		return nil, 0, err
	}
	if head < n {
		if _, err := s.f.ReadAt(buf[head*slotSize:], s.offs[ti]); err != nil {
			return nil, 0, err
		}
	}
	var out []Point
	for i := int64(0); i < n; i++ {
		idx := first + i
		var sl slot
		sl.decode(buf[i*slotSize:])
		if int64(sl.start) != idx || sl.n == 0 {
			continue
		}
		p := Point{Time: time.Unix(idx*t.Period, 0).UTC(), N: int(sl.n), NOK: int(sl.nOK), Loss: float64(sl.sumLoss) / float64(sl.n)}
		if sl.nOK > 0 {
			p.Min, p.Max, p.Med = float64(sl.min), float64(sl.max), float64(sl.sumMed)/float64(sl.nOK)
		}
		out = append(out, p)
	}
	return out, time.Duration(t.Period) * time.Second, nil
}

// Availability is the share of samples with at least one reply between from and now, plus the
// number of samples it is based on.
func (s *Series) Availability(from, to time.Time) (float64, int, error) {
	pts, _, err := s.Read(from, to)
	if err != nil {
		return 0, 0, err
	}
	var n, ok int
	for _, p := range pts {
		n += p.N
		ok += p.NOK
	}
	if n == 0 {
		return 0, 0, nil
	}
	return float64(ok) / float64(n), n, nil
}
