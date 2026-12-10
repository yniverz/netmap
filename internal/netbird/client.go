// Package netbird reads the parts of a NetBird management API that netmap draws.
//
// Only GET requests are made. Everything that can hold a secret (service passwords, PINs,
// header-auth values, custom target headers) is dropped while decoding: the structs below
// simply have no fields for them, so they never reach memory beyond the HTTP body.
package netbird

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// Client talks to the NetBird management API with a personal access token.
type Client struct {
	base  string
	token string
	http  *http.Client
}

// New returns a client for the management URL (e.g. https://netbird.example.com).
func New(baseURL, token string) (*Client, error) {
	u, err := url.Parse(strings.TrimRight(baseURL, "/"))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("invalid NetBird URL %q", baseURL)
	}
	if token == "" {
		return nil, fmt.Errorf("NetBird token is empty")
	}
	return &Client{base: u.String() + "/api", token: token, http: &http.Client{Timeout: 30 * time.Second}}, nil
}

func (c *Client) get(ctx context.Context, path string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Token "+c.token)
	req.Header.Set("Accept", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("GET %s: %w", path, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return fmt.Errorf("GET %s: %w", path, err)
	}
	if resp.StatusCode != http.StatusOK {
		msg := strings.TrimSpace(string(body))
		if len(msg) > 200 {
			msg = msg[:200]
		}
		return fmt.Errorf("GET %s: HTTP %d: %s", path, resp.StatusCode, msg)
	}
	if err := json.Unmarshal(body, out); err != nil {
		return fmt.Errorf("GET %s: %w", path, err)
	}
	return nil
}

// Fetch reads everything netmap needs. A failing optional endpoint (zones, services – older
// servers lack them) is recorded in Snapshot.Missing instead of failing the whole sync.
func (c *Client) Fetch(ctx context.Context) (*Snapshot, error) {
	s := &Snapshot{FetchedAt: time.Now().UTC()}
	required := []struct {
		path string
		out  any
	}{
		{"/peers", &s.Peers},
		{"/groups", &s.Groups},
		{"/policies", &s.Policies},
		{"/routes", &s.Routes},
		{"/networks", &s.Networks},
	}
	for _, r := range required {
		if err := c.get(ctx, r.path, r.out); err != nil {
			return nil, err
		}
	}
	for i := range s.Networks {
		n := &s.Networks[i]
		if err := c.get(ctx, "/networks/"+url.PathEscape(n.ID)+"/resources", &n.ResourceList); err != nil {
			return nil, err
		}
		if err := c.get(ctx, "/networks/"+url.PathEscape(n.ID)+"/routers", &n.RouterList); err != nil {
			return nil, err
		}
	}
	defer s.redact()
	optional := []struct {
		path string
		out  any
	}{
		{"/dns/zones", &s.Zones},
		{"/reverse-proxies/services", &s.Services},
	}
	for _, r := range optional {
		if err := c.get(ctx, r.path, r.out); err != nil {
			s.Missing = append(s.Missing, err.Error())
		}
	}
	// only some servers have it (not upstream NetBird): its absence is no finding
	_ = c.get(ctx, "/proxy-instances", &s.ProxyInstances)
	return s, nil
}

// secretish matches path parts that look like capability tokens (long random strings).
var secretish = regexp.MustCompile(`[A-Za-z0-9_\-]{24,}`)

// RedactPath hides long random-looking parts of a target path (e.g. "/mcp-<token>"): such
// paths are effectively passwords.
func RedactPath(p string) string {
	return secretish.ReplaceAllStringFunc(p, func(m string) string {
		var digits, letters int
		for _, r := range m {
			switch {
			case r >= '0' && r <= '9':
				digits++
			case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z':
				letters++
			}
		}
		if digits >= 4 && letters >= 4 {
			return m[:4] + "…"
		}
		return m
	})
}

func (s *Snapshot) redact() {
	for i := range s.Services {
		for j := range s.Services[i].Targets {
			t := &s.Services[i].Targets[j]
			t.Path = RedactPath(t.Path)
		}
	}
}
