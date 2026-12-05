package monitor

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Notifier sends a text message somewhere.
type Notifier interface {
	Send(ctx context.Context, text string) error
	Name() string
}

// Telegram sends through a bot (like Uptime Kuma's Telegram notification).
type Telegram struct {
	Token  string
	ChatID string
	HTTP   *http.Client
	api    string // override for tests
}

func (t *Telegram) Name() string { return "Telegram" }

func (t *Telegram) Send(ctx context.Context, text string) error {
	api := t.api
	if api == "" {
		api = "https://api.telegram.org"
	}
	hc := t.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 20 * time.Second}
	}
	body, _ := json.Marshal(map[string]any{"chat_id": t.ChatID, "text": text, "parse_mode": "HTML", "disable_web_page_preview": true})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, api+"/bot"+url.PathEscape(t.Token)+"/sendMessage", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		// never let the token (it is in the URL) reach logs
		return fmt.Errorf("telegram: %s", strings.ReplaceAll(err.Error(), t.Token, "…"))
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 300))
		return fmt.Errorf("telegram: HTTP %d %s", resp.StatusCode, strings.ReplaceAll(string(b), t.Token, "…"))
	}
	return nil
}

var icons = map[string]string{EvDown: "🔴", EvUp: "🟢", EvLatency: "🟠", EvLatencyOK: "🟢", EvLoss: "🟠", EvLossOK: "🟢",
	EvRoute: "🛣", EvCert: "🔐", EvCertOK: "🟢", EvOffline: "⚪", EvOnline: "🟢", EvShift: "🟡", EvShiftOK: "🟢",
	EvJitter: "🟡", EvJitterOK: "🟢", EvPattern: "🔁", EvLearned: "🧠", EvCleared: "⚪", EvGroup: "🟣", EvGroupOK: "🟢"}

// kindText names an event kind in a summary line ("down on 7 checks: …").
var kindText = map[string]string{EvDown: "down", EvUp: "up again", EvLatency: "high latency", EvLatencyOK: "latency normal again",
	EvLoss: "packet loss", EvLossOK: "loss gone", EvRoute: "route changed", EvCert: "certificate expiring",
	EvCertOK: "certificate renewed", EvOffline: "offline in NetBird", EvOnline: "back in NetBird",
	EvShift: "unusual latency level", EvShiftOK: "latency level normal again", EvJitter: "unusual jitter",
	EvJitterOK: "jitter normal again", EvPattern: "pattern changed", EvLearned: "pattern learned", EvCleared: "cleared", EvGroup: "many checks at once", EvGroupOK: "checks back to normal"}

// eventLink is the monitoring view's address for an event: the check with the incident shaded in the
// range that fits it (#checks/<id|by>?at=<start ms>[&end=<ms>]), a group incident highlighted in the
// incidents tab (#incidents?at=<start ms>). Empty without NETMAP_PUBLIC_URL.
func (m *Monitor) eventLink(e Event) string {
	if m.cfg.PublicURL == "" {
		return ""
	}
	base := strings.TrimRight(m.cfg.PublicURL, "/") + "/monitor"
	start, end := m.incidentSpan(e)
	q := fmt.Sprintf("?at=%d", start.UnixMilli())
	if !end.IsZero() {
		q += fmt.Sprintf("&end=%d", end.UnixMilli())
	}
	if e.Check == groupCheck {
		return base + "#incidents" + q
	}
	by := e.By
	if by == "netbird" {
		by = Server
	}
	return base + "#checks/" + url.PathEscape(trimTrace(e.Check)+"|"+by) + q
}

// batchLink: the one link of a message – straight to the check (or group incident) when everything in it is
// about one, else the incidents tab with what is going on now.
func (m *Monitor) batchLink(es []Event) string {
	if m.cfg.PublicURL == "" || len(es) == 0 {
		return ""
	}
	target := func(e Event) string {
		by := e.By
		if by == "netbird" {
			by = Server
		}
		return trimTrace(e.Check) + "|" + by
	}
	first := es[0]
	for _, e := range es {
		if target(e) != target(es[0]) {
			return strings.TrimRight(m.cfg.PublicURL, "/") + "/monitor#incidents"
		}
		if e.Problem && !first.Problem {
			first = e // the problem decides what is shaded
		}
	}
	return m.eventLink(first)
}

// incidentSpan: when the incident an event belongs to started and (for a recovery) ended. An opening event
// starts it; a closing one looks back for the event that opened it; instant events are a point in time.
func (m *Monitor) incidentSpan(e Event) (start, end time.Time) {
	ki, ok := incidentKind[e.Kind]
	if !ok {
		return e.Time, e.Time // route, pattern, learned, cleared
	}
	if ki.open {
		return e.Time, time.Time{}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := len(m.events) - 1; i >= 0; i-- {
		o := m.events[i]
		if o.Check == e.Check && o.By == e.By && o.Kind == ki.kind && !o.Time.After(e.Time) {
			return o.Time, e.Time
		}
	}
	return e.Time, e.Time
}

func (m *Monitor) formatEvents(es []Event) string {
	var b strings.Builder
	if len(es) > 1 {
		fmt.Fprintf(&b, "<b>netmap: %d events</b>\n", len(es))
	}
	// many checks with the same kind of event in one batch = one cause: one line with the names
	byKind := map[string][]Event{}
	for _, e := range es {
		byKind[e.Kind] = append(byKind[e.Kind], e)
	}
	lines := 0
	done := map[string]bool{}
	for _, e := range es {
		if lines >= 15 {
			break
		}
		if group := byKind[e.Kind]; len(group) >= 4 {
			if done[e.Kind] {
				continue
			}
			done[e.Kind] = true
			names := make([]string, 0, 6)
			for i, g := range group {
				if i == 6 {
					names = append(names, fmt.Sprintf("+%d more", len(group)-6))
					break
				}
				names = append(names, html.EscapeString(g.Name))
			}
			fmt.Fprintf(&b, "%s %s on %d checks: %s\n", icons[e.Kind], kindText[e.Kind], len(group), strings.Join(names, ", "))
			lines++
			continue
		}
		by := ""
		if e.By != Server && e.By != "netbird" {
			by = " <i>(from " + html.EscapeString(e.By) + ")</i>"
		}
		fmt.Fprintf(&b, "%s %s%s%s\n", icons[e.Kind], html.EscapeString(e.Message), by, html.EscapeString(othersText(e)))
		lines++
	}
	if lines >= 15 {
		fmt.Fprintf(&b, "… and more – see the monitoring view\n")
	}
	if link := m.batchLink(es); link != "" {
		fmt.Fprintf(&b, "<a href=\"%s\">open the monitoring view</a>", html.EscapeString(link))
	}
	return b.String()
}

// runNotifier sends queued events every 20 s as one message (retries keep at most 500).
func (m *Monitor) runNotifier(ctx context.Context) {
	if m.notifier == nil {
		return
	}
	t := time.NewTicker(20 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		m.mu.Lock()
		batch := m.pending
		m.pending = nil
		m.mu.Unlock()
		if len(batch) == 0 {
			continue
		}
		sctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		err := m.notifier.Send(sctx, m.formatEvents(batch))
		cancel()
		m.mu.Lock()
		if err != nil {
			m.cfg.Log.Warn("notification failed, will retry", "via", m.notifier.Name(), "err", err)
			m.pending = append(batch, m.pending...)
			if len(m.pending) > 500 {
				m.pending = m.pending[len(m.pending)-500:]
			}
			m.notifyErr, m.notifyErrAt = err.Error(), time.Now()
		} else {
			m.notifyOK = time.Now()
			m.notifyErr = ""
		}
		m.mu.Unlock()
	}
}

// TestNotify sends a test message right away.
func (m *Monitor) TestNotify(ctx context.Context) error {
	if m.notifier == nil {
		return fmt.Errorf("no notifier configured (set NETMAP_TELEGRAM_TOKEN and NETMAP_TELEGRAM_CHAT)")
	}
	err := m.notifier.Send(ctx, "✅ netmap test message – notifications work.")
	m.mu.Lock()
	if err != nil {
		m.notifyErr, m.notifyErrAt = err.Error(), time.Now()
	} else {
		m.notifyOK, m.notifyErr = time.Now(), ""
	}
	m.mu.Unlock()
	return err
}

// NotifyStatus says how notifications are doing.
type NotifyStatus struct {
	Via       string    `json:"via,omitempty"`
	LastOK    time.Time `json:"last_ok,omitzero"`
	LastError string    `json:"last_error,omitempty"`
	ErrorAt   time.Time `json:"error_at,omitzero"`
	Pending   int       `json:"pending"`
}

func (m *Monitor) NotifyStatus() NotifyStatus {
	m.mu.RLock()
	defer m.mu.RUnlock()
	s := NotifyStatus{LastOK: m.notifyOK, LastError: m.notifyErr, ErrorAt: m.notifyErrAt, Pending: len(m.pending)}
	if m.notifier != nil {
		s.Via = m.notifier.Name()
	}
	return s
}

// Health says whether the monitoring itself works – for an outside watchdog (GET /healthz/monitor): checks
// are being measured and the last notification attempt didn't fail. Reasons are short and name nothing
// from the network.
func (m *Monitor) Health(now time.Time) []string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var why []string
	var newest time.Time
	for _, r := range m.last {
		if r.Time.After(newest) {
			newest = r.Time
		}
	}
	if len(m.checks) > 0 && now.Sub(m.started) > 3*time.Minute && now.Sub(newest) > 3*time.Minute {
		if newest.IsZero() {
			why = append(why, "no measurements yet")
		} else {
			why = append(why, fmt.Sprintf("no measurements for %s", now.Sub(newest).Round(time.Minute)))
		}
	}
	if m.notifier != nil && !m.notifyErrAt.IsZero() && m.notifyErrAt.After(m.notifyOK) {
		why = append(why, "notifications failing since "+m.notifyErrAt.UTC().Format("15:04 UTC"))
	}
	return why
}
