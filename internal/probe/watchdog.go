package probe

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/yniverz/netmap/internal/notify"
	"github.com/yniverz/netmap/internal/paths"
)

// LostAfter: how long without the brain before probes compare notes.
const LostAfter = 3 * time.Minute

// PeerStatus is what a probe answers on GET /peer.
type PeerStatus struct {
	Name      string    `json:"name"`
	Site      string    `json:"site"`
	BrainOKAt time.Time `json:"brain_ok_at,omitzero"`
	Version   string    `json:"version"`
}

// Watchdog keeps the brain's last answer and, when it is gone, asks the other probes; probes of at least
// two sites agreeing = one of them notifies.
type Watchdog struct {
	Name     string
	Version  string
	StateDir string
	Log      *slog.Logger
	// Notifier builds the sender from the settings the brain handed out (nil = Telegram)
	Notifier func(*paths.NotifyShare) notify.Notifier
	HTTP     *http.Client

	mu       sync.Mutex
	resp     paths.TaskResponse
	brainOK  time.Time
	alerted  bool
	lostFrom time.Time
}

type wdState struct {
	Resp    paths.TaskResponse `json:"resp"`
	Alerted bool               `json:"alerted"`
	BrainOK time.Time          `json:"brain_ok"`
}

func (w *Watchdog) path() string { return filepath.Join(w.StateDir, "watchdog.json") }

// Load restores the last brain answer (peers, key, notifier) from disk.
func (w *Watchdog) Load() {
	if w.StateDir == "" {
		return
	}
	raw, err := os.ReadFile(w.path())
	if err != nil {
		return
	}
	var st wdState
	if json.Unmarshal(raw, &st) == nil {
		w.mu.Lock()
		w.resp, w.alerted, w.brainOK = st.Resp, st.Alerted, st.BrainOK
		w.mu.Unlock()
	}
}

func (w *Watchdog) saveLocked() {
	if w.StateDir == "" {
		return
	}
	raw, _ := json.Marshal(wdState{Resp: w.resp, Alerted: w.alerted, BrainOK: w.brainOK})
	tmp := w.path() + ".tmp"
	if os.WriteFile(tmp, raw, 0o600) == nil {
		os.Rename(tmp, w.path())
	}
}

// OnTasks keeps the latest answer of the brain.
func (w *Watchdog) OnTasks(r paths.TaskResponse) {
	w.mu.Lock()
	defer w.mu.Unlock()
	r.Checks = nil
	changed := w.resp.PeerKey != r.PeerKey || len(w.resp.Peers) != len(r.Peers) || (w.resp.Notify == nil) != (r.Notify == nil)
	w.resp = r
	if changed {
		w.saveLocked()
	}
}

// OnContact records whether the brain answered.
func (w *Watchdog) OnContact(ok bool) {
	if !ok {
		return
	}
	w.mu.Lock()
	was := w.alerted
	lost := w.lostFrom
	w.brainOK, w.alerted, w.lostFrom = time.Now(), false, time.Time{}
	w.saveLocked()
	w.mu.Unlock()
	if was {
		msg := "🟢 netmap brain reachable again"
		if !lost.IsZero() {
			msg += fmt.Sprintf(" (unreachable for %d min)", int(time.Since(lost).Minutes()+0.5))
		}
		w.send(context.Background(), msg)
	}
}

// Handler answers other probes (GET /peer, peer key required).
func (w *Watchdog) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /peer", func(rw http.ResponseWriter, r *http.Request) {
		w.mu.Lock()
		key := w.resp.PeerKey
		st := PeerStatus{Name: w.Name, Site: w.resp.Site, BrainOKAt: w.brainOK, Version: w.Version}
		w.mu.Unlock()
		if key == "" || subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Netmap-Peer")), []byte(key)) != 1 {
			http.Error(rw, "forbidden", http.StatusForbidden)
			return
		}
		rw.Header().Set("Content-Type", "application/json")
		json.NewEncoder(rw).Encode(st)
	})
	return mux
}

// PeerHandler is the brain's answer on the peer port: it is always in contact with itself.
func PeerHandler(name, site string, key func() string, version string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /peer", func(rw http.ResponseWriter, r *http.Request) {
		if k := key(); k == "" || subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Netmap-Peer")), []byte(k)) != 1 {
			http.Error(rw, "forbidden", http.StatusForbidden)
			return
		}
		rw.Header().Set("Content-Type", "application/json")
		json.NewEncoder(rw).Encode(PeerStatus{Name: name, Site: site, BrainOKAt: time.Now(), Version: version})
	})
	return mux
}

func (w *Watchdog) ask(ctx context.Context, p paths.Peer, key string) (PeerStatus, error) {
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(cctx, http.MethodGet, strings.TrimRight(p.URL, "/")+"/peer", nil)
	req.Header.Set("X-Netmap-Peer", key)
	c := w.HTTP
	if c == nil {
		c = &http.Client{Timeout: 6 * time.Second}
	}
	resp, err := c.Do(req)
	if err != nil {
		return PeerStatus{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return PeerStatus{}, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	var st PeerStatus
	err = json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&st)
	return st, err
}

// Run checks every 30 s whether the brain is gone, and if so whether this probe should say so.
func (w *Watchdog) Run(ctx context.Context) {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			w.check(ctx, time.Now())
		}
	}
}

func (w *Watchdog) check(ctx context.Context, now time.Time) {
	w.mu.Lock()
	resp, ok, alerted := w.resp, w.brainOK, w.alerted
	w.mu.Unlock()
	if ok.IsZero() || now.Sub(ok) < LostAfter || alerted || resp.PeerKey == "" {
		return
	}
	type seen struct {
		peer paths.Peer
		st   PeerStatus
		err  error
	}
	var all []seen
	for _, p := range resp.Peers {
		st, err := w.ask(ctx, p, resp.PeerKey)
		all = append(all, seen{p, st, err})
	}
	agree := []string{w.Name}
	sites := map[string]bool{resp.Site: true}
	var reach, unreach []string
	siteLabel := map[string]string{}
	for _, s := range all {
		label := s.peer.Name + " (" + s.peer.Site + ")"
		if s.err != nil {
			unreach = append(unreach, label)
			continue
		}
		if s.peer.Name == resp.Brain {
			// the brain answers its peer port: it runs, only our way to it is broken
			return
		}
		reach = append(reach, label)
		siteLabel[s.peer.Site] = s.st.Site
		if s.st.BrainOKAt.IsZero() || now.Sub(s.st.BrainOKAt) >= LostAfter {
			agree = append(agree, s.peer.Name)
			sites[s.peer.Site] = true
		}
	}
	if len(sites) < 2 {
		return // nobody in another site misses the brain: our own site's problem, the brain reports it
	}
	sort.Strings(agree)
	if agree[0] != w.Name {
		return // another probe sends it
	}
	// is the brain's whole site gone, or just the brain?
	brainSiteGone := true
	for _, s := range all {
		if s.peer.Site == resp.BrainSite && s.err == nil {
			brainSiteGone = false
		}
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "🔴 netmap brain unreachable since %s\nseen from probes %s", ok.Local().Format("15:04"), strings.Join(agree, ", "))
	if brainSiteGone {
		fmt.Fprintf(&sb, "\nprobably site %s (no probe there answers either)", resp.BrainSite)
	} else {
		sb.WriteString("\nprobably the brain itself (other probes in its site still answer)")
	}
	if len(unreach) > 0 {
		sb.WriteString("\nnot answering: " + strings.Join(unreach, ", "))
	}
	if len(reach) > 0 {
		sb.WriteString("\nstill answering: " + strings.Join(reach, ", "))
	}
	w.send(ctx, sb.String())
	w.mu.Lock()
	w.alerted, w.lostFrom = true, ok
	w.saveLocked()
	w.mu.Unlock()
}

func (w *Watchdog) send(ctx context.Context, msg string) {
	w.mu.Lock()
	share := w.resp.Notify
	w.mu.Unlock()
	var n notify.Notifier
	if w.Notifier != nil {
		n = w.Notifier(share)
	} else if share != nil && share.TelegramToken != "" {
		n = &notify.Telegram{Token: share.TelegramToken, ChatID: share.TelegramChat}
	}
	if n == nil {
		if w.Log != nil {
			w.Log.Warn("no notifier from the brain yet", "msg", msg)
		}
		return
	}
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := n.Send(cctx, msg); err != nil && w.Log != nil {
		w.Log.Warn("watchdog notification failed", "err", err)
	}
}
