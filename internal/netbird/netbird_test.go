package netbird

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRedactPath(t *testing.T) {
	cases := map[string]string{
		"":                                      "",
		"/private":                              "/private",
		"/.well-known":                          "/.well-known",
		"/oauth/register":                       "/oauth/register",
		"/mcp-0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d": "/mcp-…",
		"/averyveryverylongwordwithoutdigits":   "/averyveryverylongwordwithoutdigits",
	}
	for in, want := range cases {
		if got := RedactPath(in); got != want {
			t.Errorf("RedactPath(%q) = %q, want %q", in, got, want)
		}
	}
}

// The decoder must drop secrets: they have no fields, so re-encoding can't contain them.
func TestFetchDropsSecrets(t *testing.T) {
	svc := `[{"id":"s","domain":"a.example.com","enabled":true,
	  "auth":{"password_auth":{"enabled":true,"password":"hunter2"},"pin_auth":{"enabled":false,"pin":"1234"},
	          "header_auths":[{"enabled":true,"header":"X-Key","value":"topsecret"}]},
	  "targets":[{"target_id":"r","target_type":"host","host":"10.0.0.1","port":80,"protocol":"http",
	              "options":{"custom_headers":{"X-Detour-Key":"supersecret"}}}]}]`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Token tok" {
			http.Error(w, "no", 401)
			return
		}
		switch r.URL.Path {
		case "/api/reverse-proxies/services":
			w.Write([]byte(svc))
		case "/api/dns/zones":
			http.NotFound(w, r)
		default:
			w.Write([]byte("[]"))
		}
	}))
	defer srv.Close()
	c, err := New(srv.URL, "tok")
	if err != nil {
		t.Fatal(err)
	}
	s, err := c.Fetch(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Missing) != 1 || !strings.Contains(s.Missing[0], "/dns/zones") {
		t.Fatalf("missing = %v", s.Missing)
	}
	b, _ := json.Marshal(s)
	for _, secret := range []string{"hunter2", "1234", "topsecret", "supersecret", "X-Detour-Key"} {
		if strings.Contains(string(b), secret) {
			t.Errorf("snapshot contains %q", secret)
		}
	}
	if !s.Services[0].Auth.Password.Enabled {
		t.Error("password_auth.enabled should survive")
	}
}

func TestFetchAuthError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"message":"token invalid"}`, 401)
	}))
	defer srv.Close()
	c, _ := New(srv.URL, "bad")
	if _, err := c.Fetch(context.Background()); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("want 401 error, got %v", err)
	}
}
