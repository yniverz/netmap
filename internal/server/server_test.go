package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/fstest"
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
