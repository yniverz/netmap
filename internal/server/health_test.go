package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestHealthMonitor(t *testing.T) {
	s := New(Config{DataDir: t.TempDir(), ProxyKey: "k", SyncInterval: time.Minute})
	get := func() (int, string) {
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/healthz/monitor", nil)) // no proxy key: allowed
		return rec.Code, rec.Body.String()
	}
	if code, body := get(); code != 200 || body != "ok\n" {
		t.Fatalf("fresh start: %d %q", code, body)
	}
	s.mu.Lock()
	s.status.SyncedAt = time.Now().Add(-10 * time.Minute)
	s.mu.Unlock()
	if code, body := get(); code != http.StatusServiceUnavailable || !strings.Contains(body, "NetBird sync failing") {
		t.Fatalf("stale map: %d %q", code, body)
	}
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/api/v1/state", nil))
	if rec.Code == 200 {
		t.Fatal("other paths still need the proxy key")
	}
}
