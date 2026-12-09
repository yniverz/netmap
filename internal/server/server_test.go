package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/yniverz/netmap/internal/paths"
)

func TestProxyKey(t *testing.T) {
	s := New(Config{ProxyKey: "k", Web: fstest.MapFS{"index.html": {Data: []byte("hi")}}})
	h := s.Handler()
	cases := []struct {
		path, key string
		want      int
	}{
		{"/healthz", "", 200},
		{"/api/model", "", 403},
		{"/api/model", "wrong", 403},
		{"/api/model", "k", 200},
		{"/", "k", 200},
	}
	for _, c := range cases {
		r := httptest.NewRequest("GET", c.path, nil)
		if c.key != "" {
			r.Header.Set("X-Netmap-Key", c.key)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != c.want {
			t.Errorf("%s key=%q: %d, want %d", c.path, c.key, w.Code, c.want)
		}
	}
}

func TestInlineOverlay(t *testing.T) {
	s := New(Config{OverlayInline: "title: inline\nmap: {id: a, label: A}\n", OverlayPath: "/does/not/matter", Web: fstest.MapFS{}})
	if !s.loadOverlay(true) || s.ov.Title != "inline" || s.status.OverlayError != "" {
		t.Fatalf("inline overlay not used: %+v %q", s.ov, s.status.OverlayError)
	}
	if s.loadOverlay(false) {
		t.Fatal("inline overlay should only load once")
	}
	bad := New(Config{OverlayInline: "map: {labl: x}", Web: fstest.MapFS{}})
	bad.loadOverlay(true)
	if bad.status.OverlayError == "" {
		t.Fatal("broken inline overlay should be reported")
	}
}

func TestSyncNeedsHeader(t *testing.T) {
	s := New(Config{Web: fstest.MapFS{}})
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, httptest.NewRequest("POST", "/api/sync", nil))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("sync without X-Netmap header: %d", w.Code)
	}
}

func TestProbeEndpoints(t *testing.T) {
	br, err := paths.New(paths.Config{DataDir: t.TempDir(), Probes: map[string]paths.ProbeConfig{"p1": {Token: "0123456789abcdef0123456789"}}})
	if err != nil {
		t.Fatal(err)
	}
	s := New(Config{ProxyKey: "k", Brain: br, Web: fstest.MapFS{}})
	h := s.Handler()
	call := func(method, path, bearer, body string) int {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		if bearer != "" {
			r.Header.Set("Authorization", "Bearer "+bearer)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	if c := call("POST", "/api/probe/tasks", "", "{}"); c != 401 {
		t.Errorf("no token: %d", c)
	}
	if c := call("POST", "/api/probe/tasks", "wrong-token-wrong-token-xx", "{}"); c != 401 {
		t.Errorf("wrong token: %d", c)
	}
	if c := call("POST", "/api/probe/tasks", "0123456789abcdef0123456789", "{}"); c != 200 {
		t.Errorf("probe token (no proxy key needed): %d", c)
	}
	if c := call("POST", "/api/probe/results", "0123456789abcdef0123456789", "[]"); c != 200 {
		t.Errorf("results: %d", c)
	}
	if c := call("GET", "/api/v1/state", "0123456789abcdef0123456789", ""); c != 403 {
		t.Errorf("a probe token must not open the rest of the API: %d", c)
	}
}
