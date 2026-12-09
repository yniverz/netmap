package probe

import (
	"context"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yniverz/netmap/internal/notify"
	"github.com/yniverz/netmap/internal/paths"
)

type rec struct {
	mu   sync.Mutex
	msgs []string
}

func (r *rec) Name() string { return "rec" }
func (r *rec) Send(_ context.Context, s string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.msgs = append(r.msgs, s)
	return nil
}

// three probes in two sites lose the brain: exactly one of them reports it, once
func TestWatchdogOneMessage(t *testing.T) {
	sent := &rec{}
	names := []string{"x1", "x2", "y1"}
	sites := map[string]string{"x1": "x", "x2": "x", "y1": "y"}
	wds := map[string]*Watchdog{}
	urls := map[string]string{}
	for _, n := range names {
		w := &Watchdog{Name: n, Notifier: func(*paths.NotifyShare) notify.Notifier { return sent }}
		wds[n] = w
		srv := httptest.NewServer(w.Handler())
		defer srv.Close()
		urls[n] = srv.URL
	}
	lost := time.Now().Add(-10 * time.Minute)
	for _, n := range names {
		var peers []paths.Peer
		for _, m := range names {
			if m != n {
				peers = append(peers, paths.Peer{Name: m, Site: sites[m], URL: urls[m]})
			}
		}
		// the brain (site "b") is gone: its peer URL refuses
		peers = append(peers, paths.Peer{Name: "brain", Site: "b", URL: "http://127.0.0.1:1"})
		wds[n].OnTasks(paths.TaskResponse{Probe: n, Site: sites[n], Peers: peers, PeerKey: "k", Brain: "brain", BrainSite: "b"})
		wds[n].brainOK = lost
	}
	for range 2 {
		for _, n := range names {
			wds[n].check(context.Background(), time.Now())
		}
	}
	if len(sent.msgs) != 1 || !strings.Contains(sent.msgs[0], "probably site b") || !strings.Contains(sent.msgs[0], "x1, x2, y1") {
		t.Fatalf("want one message from x1, got %q", sent.msgs)
	}
	wds["x1"].OnContact(true)
	if len(sent.msgs) != 2 || !strings.Contains(sent.msgs[1], "reachable again") {
		t.Fatalf("want a recovery message, got %q", sent.msgs)
	}
}

// probes of one site only: their own site's problem, no message
func TestWatchdogOneSiteStaysQuiet(t *testing.T) {
	sent := &rec{}
	w := &Watchdog{Name: "x1", Notifier: func(*paths.NotifyShare) notify.Notifier { return sent }}
	other := &Watchdog{Name: "y1"}
	srv := httptest.NewServer(other.Handler())
	defer srv.Close()
	other.OnTasks(paths.TaskResponse{Probe: "y1", Site: "y", PeerKey: "k"})
	other.brainOK = time.Now() // y1 still talks to the brain
	w.OnTasks(paths.TaskResponse{Probe: "x1", Site: "x", PeerKey: "k", Peers: []paths.Peer{{Name: "y1", Site: "y", URL: srv.URL}}, BrainSite: "b"})
	w.brainOK = time.Now().Add(-10 * time.Minute)
	w.check(context.Background(), time.Now())
	if len(sent.msgs) != 0 {
		t.Fatalf("only this probe misses the brain: %q", sent.msgs)
	}
}
