package monitor

import (
	"encoding/json"
	"os"
	"path/filepath"
	"time"
)

// Settings are the alerting rules, editable in the monitoring view and kept in
// $NETMAP_DATA/monitor-settings.json.
type Settings struct {
	DownAfter        int     `json:"down_after"`          // consecutive failed checks before "down" (Kuma: retries)
	UpAfter          int     `json:"up_after"`            // consecutive good checks before "up" again
	LatencyFactor    float64 `json:"latency_factor"`      // alert when the median exceeds normal × factor …
	LatencyMinMs     float64 `json:"latency_min_ms"`      // … and normal + this many ms (ignores tiny absolute jumps)
	LatencyMinMsHTTP float64 `json:"latency_min_ms_http"` // the same margin for HTTPS checks
	LatencyMinutes   int     `json:"latency_minutes"`     // … for this many measurements in a row
	LossPercent      float64 `json:"loss_percent"`        // alert when the loss over the last 5 measurements is at least this
	RouteConfirm     int     `json:"route_confirm"`       // a new route must be seen this many times in a row
	TraceInterval    int     `json:"trace_interval"`      // seconds between traceroutes of one target
	CertDays         int     `json:"cert_days"`           // warn this many days before a certificate expires
	// AnomalySensitivity: off | low | normal | high – how far from its normal a check must be
	AnomalySensitivity string `json:"anomaly_sensitivity"`
	// GroupMin: this many checks unusual in the same 5-minute window open one "checks at once" incident (2–100)
	GroupMin int `json:"group_min"`
	// BaselineSince: what is "normal" is learned only from data after this (after a change of path or line)
	BaselineSince time.Time `json:"baseline_since,omitzero"`
	// Notify says which event kinds are sent to Telegram.
	Notify map[string]bool           `json:"notify"`
	Checks map[string]*CheckSettings `json:"checks"`
}

// CheckSettings override the defaults for one check (key: check id).
type CheckSettings struct {
	MuteUntil    time.Time `json:"mute_until,omitzero"` // no notifications until then (events are still logged)
	Notify       *bool     `json:"notify,omitempty"`    // false = never notify for this check, true = always
	LatencyMinMs float64   `json:"latency_min_ms,omitempty"`
	NoAnomaly    bool      `json:"no_anomaly,omitempty"` // no latency alerts for this check: neither "latency high" nor unusual latency/jitter (down + loss stay)
	NoRoute      bool      `json:"no_route,omitempty"`   // no route-change alerts for this check (its route history is still kept)
	Note         string    `json:"note,omitempty"`
}

// Event kinds.
const (
	EvDown      = "down"
	EvUp        = "up"
	EvLatency   = "latency"
	EvLatencyOK = "latency_ok"
	EvLoss      = "loss"
	EvLossOK    = "loss_ok"
	EvRoute     = "route"
	EvCert      = "cert"
	EvOffline   = "offline"
	EvOnline    = "online"
	EvCertOK    = "cert_ok"  // certificate renewed after a warning
	EvShift     = "shift"    // latency level unusual (anomaly)
	EvShiftOK   = "shift_ok" //
	EvJitter    = "jitter"   // jitter (smoke) unusual (anomaly)
	EvJitterOK  = "jitter_ok"
	EvPattern   = "pattern" // a known pattern missed, ran long/short or late
	EvLearned   = "learned" // a recurring deviation became a known pattern
	EvGroup     = "group"   // several checks unusual at once
	EvGroupOK   = "group_ok"
	EvCleared   = "cleared" // an alert ended without a recovery (peer went offline): closes its incident
)

func defaultSettings() *Settings {
	return &Settings{DownAfter: 3, UpAfter: 2, LatencyFactor: 2, LatencyMinMs: 20, LatencyMinMsHTTP: 100, LatencyMinutes: 3, LossPercent: 20,
		RouteConfirm: 2, TraceInterval: 120, CertDays: 14,
		Notify: map[string]bool{EvDown: true, EvUp: true, EvLatency: true, EvLatencyOK: false, EvLoss: true, EvLossOK: false,
			EvRoute: true, EvCert: true, EvCertOK: false, EvOffline: false, EvOnline: false,
			EvShift: true, EvShiftOK: false, EvJitter: true, EvJitterOK: false, EvPattern: true, EvLearned: true, EvGroup: true, EvGroupOK: false},
		AnomalySensitivity: "normal", GroupMin: 3,
		Checks: map[string]*CheckSettings{}}
}

// sanitize keeps values in sane ranges (the file and the API are both inputs).
func (s *Settings) sanitize() {
	d := defaultSettings()
	clampI := func(v *int, lo, hi, def int) {
		if *v < lo || *v > hi {
			*v = def
		}
	}
	clampF := func(v *float64, lo, hi, def float64) {
		if *v < lo || *v > hi {
			*v = def
		}
	}
	clampI(&s.DownAfter, 1, 60, d.DownAfter)
	clampI(&s.UpAfter, 1, 60, d.UpAfter)
	clampF(&s.LatencyFactor, 1.1, 50, d.LatencyFactor)
	clampF(&s.LatencyMinMs, 0, 10000, d.LatencyMinMs)
	if s.LatencyMinMsHTTP == 0 { // settings files from before 0.4.3
		s.LatencyMinMsHTTP = d.LatencyMinMsHTTP
	}
	clampF(&s.LatencyMinMsHTTP, 0, 10000, d.LatencyMinMsHTTP)
	clampI(&s.LatencyMinutes, 1, 60, d.LatencyMinutes)
	clampF(&s.LossPercent, 1, 100, d.LossPercent)
	clampI(&s.RouteConfirm, 1, 20, d.RouteConfirm)
	clampI(&s.TraceInterval, 60, 3600, d.TraceInterval)
	clampI(&s.CertDays, 0, 365, d.CertDays)
	if s.BaselineSince.After(time.Now().Add(time.Minute)) {
		s.BaselineSince = time.Time{}
	}
	if s.GroupMin < 2 || s.GroupMin > 100 { // also a settings file from before (no value)
		s.GroupMin = d.GroupMin
	}
	switch s.AnomalySensitivity {
	case "off", "low", "normal", "high":
	default:
		s.AnomalySensitivity = d.AnomalySensitivity
	}
	if s.Notify == nil {
		s.Notify = d.Notify
	}
	for k, v := range d.Notify {
		if _, ok := s.Notify[k]; !ok {
			s.Notify[k] = v
		}
	}
	if s.Checks == nil {
		s.Checks = map[string]*CheckSettings{}
	}
	for k, c := range s.Checks {
		if c == nil {
			delete(s.Checks, k)
		}
	}
}

func (m *Monitor) settingsPath() string { return filepath.Join(m.cfg.DataDir, "monitor-settings.json") }

func (m *Monitor) loadSettings() {
	s := defaultSettings()
	if b, err := os.ReadFile(m.settingsPath()); err == nil {
		_ = json.Unmarshal(b, s)
	}
	s.sanitize()
	m.settings = s
}

// Settings returns a copy of the current settings.
func (m *Monitor) Settings() Settings {
	m.mu.RLock()
	defer m.mu.RUnlock()
	b, _ := json.Marshal(m.settings)
	var c Settings
	_ = json.Unmarshal(b, &c)
	return c
}

// SetSettings replaces the settings (after sanitising) and saves them.
func (m *Monitor) SetSettings(s Settings) error {
	s.sanitize()
	m.mu.Lock()
	if !s.BaselineSince.Equal(m.settings.BaselineSince) {
		for _, a := range m.alerts {
			a.baseline, a.baselineAt = 0, time.Time{} // recompute from the new start
		}
	}
	m.settings = &s
	m.applyTraceInterval()
	m.mu.Unlock()
	return m.saveSettings()
}

func (m *Monitor) saveSettings() error {
	m.mu.RLock()
	b, err := json.MarshalIndent(m.settings, "", " ")
	m.mu.RUnlock()
	if err != nil {
		return err
	}
	tmp := m.settingsPath() + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, m.settingsPath())
}

// Mute silences notifications of one check for d (0 = unmute).
func (m *Monitor) Mute(check string, d time.Duration) error {
	m.mu.Lock()
	cs := m.settings.Checks[check]
	if cs == nil {
		cs = &CheckSettings{}
		m.settings.Checks[check] = cs
	}
	if d <= 0 {
		cs.MuteUntil = time.Time{}
	} else {
		cs.MuteUntil = time.Now().Add(d).UTC()
	}
	m.mu.Unlock()
	return m.saveSettings()
}

// applyTraceInterval gives every traceroute the configured interval; a shorter one takes effect at
// once instead of after the old, longer wait (m.mu held).
func (m *Monitor) applyTraceInterval() {
	iv := m.settings.TraceInterval
	now := time.Now()
	for id, c := range m.checks {
		if !c.Trace || c.Interval == iv {
			continue
		}
		c.Interval = iv
		if next := now.Add(time.Duration(iv) * time.Second); m.nextRun[id].After(next) {
			m.nextRun[id] = next
		}
	}
}
