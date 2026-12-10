// Package proxmox reads clusters, nodes and guests from Proxmox VE (read-only API token).
//
// Configuration (NETMAP_PROXMOX), clusters separated by ";", fields by spaces:
//
//	name=<cluster> token=<user@realm!tokenid>=<secret> url=https://<node>:8006#<sha256 fingerprint> [url=…]
//
// Several url= are tried in order (any node of a cluster answers for the whole cluster). The
// fingerprint pins the node's certificate (Proxmox uses self-signed ones); without it the system
// roots are used. NETMAP_PROXMOX_PROXY (e.g. socks5://netbird:1080) is used for all requests.
package proxmox

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

// Endpoint is one node URL of a cluster with its pinned certificate.
type Endpoint struct {
	URL         string
	Fingerprint []byte // sha256 of the leaf certificate (DER); nil = system roots
}

// Source is one configured cluster.
type Source struct {
	Name      string
	TokenID   string
	Secret    string
	Endpoints []Endpoint
}

// Parse reads the NETMAP_PROXMOX value.
func Parse(cfg string) ([]Source, error) {
	var out []Source
	for i, part := range strings.Split(cfg, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		var s Source
		for _, f := range strings.Fields(part) {
			k, v, ok := strings.Cut(f, "=")
			if !ok {
				return nil, fmt.Errorf("proxmox entry %d: %q is not key=value", i+1, f)
			}
			switch k {
			case "name":
				s.Name = v
			case "token":
				id, sec, ok := strings.Cut(v, "=")
				if !ok || !strings.Contains(id, "!") {
					return nil, fmt.Errorf("proxmox entry %d: token must be user@realm!id=secret", i+1)
				}
				s.TokenID, s.Secret = id, sec
			case "url":
				u, fp, _ := strings.Cut(v, "#")
				ep := Endpoint{URL: strings.TrimRight(u, "/")}
				if fp != "" {
					b, err := hex.DecodeString(strings.ReplaceAll(fp, ":", ""))
					if err != nil || len(b) != sha256.Size {
						return nil, fmt.Errorf("proxmox entry %d: bad sha256 fingerprint for %s", i+1, u)
					}
					ep.Fingerprint = b
				}
				if pu, err := url.Parse(ep.URL); err != nil || pu.Scheme != "https" || pu.Host == "" {
					return nil, fmt.Errorf("proxmox entry %d: url must be https://host:port", i+1)
				}
				s.Endpoints = append(s.Endpoints, ep)
			default:
				return nil, fmt.Errorf("proxmox entry %d: unknown key %q", i+1, k)
			}
		}
		if s.Name == "" || s.TokenID == "" || len(s.Endpoints) == 0 {
			return nil, fmt.Errorf("proxmox entry %d needs name=, token= and at least one url=", i+1)
		}
		out = append(out, s)
	}
	return out, nil
}

// Cluster is what one source reported.
type Cluster struct {
	Name      string    `json:"name"`
	FetchedAt time.Time `json:"fetched_at"`
	Nodes     []Node    `json:"nodes"`
	Guests    []Guest   `json:"guests"`
	Error     string    `json:"error,omitempty"`
}

type Node struct {
	Name   string `json:"name"`
	IP     string `json:"ip"`
	Online bool   `json:"online"`
}

type Guest struct {
	VMID   int      `json:"vmid"`
	Name   string   `json:"name"`
	Type   string   `json:"type"` // qemu | lxc
	Node   string   `json:"node"`
	Status string   `json:"status"`
	HA     string   `json:"ha,omitempty"` // HA state ("started", …), empty = not HA-managed
	IPs    []string `json:"ips,omitempty"`
	MACs   []string `json:"macs,omitempty"`   // its network cards (lower case)
	OnBoot *bool    `json:"onboot,omitempty"` // started when its node boots (nil = config not read)
}

// Client reads all configured clusters.
type Client struct {
	sources []Source
	proxy   *url.URL
}

func New(sources []Source, proxy string) (*Client, error) {
	c := &Client{sources: sources}
	if proxy != "" {
		u, err := url.Parse(proxy)
		if err != nil {
			return nil, fmt.Errorf("NETMAP_PROXMOX_PROXY: %w", err)
		}
		c.proxy = u
	}
	return c, nil
}

func (c *Client) httpClient(ep Endpoint) *http.Client {
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if ep.Fingerprint != nil {
		want := ep.Fingerprint
		tlsCfg.InsecureSkipVerify = true // replaced by the exact pin below
		tlsCfg.VerifyPeerCertificate = func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) == 0 {
				return errors.New("no certificate")
			}
			got := sha256.Sum256(raw[0])
			if string(got[:]) != string(want) {
				return fmt.Errorf("certificate fingerprint mismatch (got %X)", got[:])
			}
			return nil
		}
	}
	tr := &http.Transport{
		TLSClientConfig:     tlsCfg,
		DialContext:         (&net.Dialer{Timeout: 10 * time.Second}).DialContext,
		TLSHandshakeTimeout: 10 * time.Second,
		MaxIdleConnsPerHost: 4,
	}
	if c.proxy != nil {
		tr.Proxy = http.ProxyURL(c.proxy)
	}
	return &http.Client{Transport: tr, Timeout: 20 * time.Second}
}

// FetchAll reads every cluster in parallel. Errors are reported per cluster.
func (c *Client) FetchAll(ctx context.Context) []Cluster {
	out := make([]Cluster, len(c.sources))
	var wg sync.WaitGroup
	for i, s := range c.sources {
		wg.Add(1)
		go func() {
			defer wg.Done()
			out[i] = c.fetch(ctx, s)
		}()
	}
	wg.Wait()
	return out
}

type api struct {
	hc   *http.Client
	base string
	auth string
}

func (a *api) get(ctx context.Context, path string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.base+"/api2/json"+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", a.auth)
	resp, err := a.hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s: HTTP %d", path, resp.StatusCode)
	}
	var env struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		return fmt.Errorf("GET %s: %w", path, err)
	}
	return json.Unmarshal(env.Data, out)
}

func (c *Client) fetch(ctx context.Context, s Source) Cluster {
	cl := Cluster{Name: s.Name, FetchedAt: time.Now().UTC()}
	var errs []string
	for _, ep := range s.Endpoints {
		a := &api{hc: c.httpClient(ep), base: ep.URL, auth: "PVEAPIToken=" + s.TokenID + "=" + s.Secret}
		if err := c.read(ctx, a, &cl); err != nil {
			errs = append(errs, ep.URL+": "+err.Error())
			continue
		}
		return cl
	}
	cl.Error = strings.Join(errs, "; ")
	return cl
}

func (c *Client) read(ctx context.Context, a *api, cl *Cluster) error {
	var status []struct {
		Type   string `json:"type"`
		Name   string `json:"name"`
		IP     string `json:"ip"`
		Online int    `json:"online"`
	}
	if err := a.get(ctx, "/cluster/status", &status); err != nil {
		return err
	}
	cl.Nodes = nil
	for _, s := range status {
		if s.Type == "node" {
			cl.Nodes = append(cl.Nodes, Node{Name: s.Name, IP: s.IP, Online: s.Online == 1})
		}
	}
	sort.Slice(cl.Nodes, func(i, j int) bool { return cl.Nodes[i].Name < cl.Nodes[j].Name })
	var res []struct {
		VMID     int    `json:"vmid"`
		Name     string `json:"name"`
		Type     string `json:"type"`
		Node     string `json:"node"`
		Status   string `json:"status"`
		HAState  string `json:"hastate"`
		Template int    `json:"template"`
	}
	if err := a.get(ctx, "/cluster/resources?type=vm", &res); err != nil {
		return err
	}
	cl.Guests = nil
	for _, r := range res {
		if r.Template == 1 {
			continue
		}
		g := Guest{VMID: r.VMID, Name: r.Name, Type: r.Type, Node: r.Node, Status: r.Status, HA: r.HAState}
		g.IPs = a.guestIPs(ctx, &g)
		cl.Guests = append(cl.Guests, g)
	}
	sort.Slice(cl.Guests, func(i, j int) bool { return cl.Guests[i].VMID < cl.Guests[j].VMID })
	return nil
}

// guestIPs: static addresses from the container config, else what a running container or
// a VM's guest agent reports. Best effort – errors just mean "no address known".
func (a *api) guestIPs(ctx context.Context, g *Guest) []string {
	path := fmt.Sprintf("/nodes/%s/%s/%d", url.PathEscape(g.Node), g.Type, g.VMID)
	var cfg map[string]any
	if err := a.get(ctx, path+"/config", &cfg); err != nil {
		return nil
	}
	ob := fmt.Sprint(cfg["onboot"]) == "1"
	g.MACs, g.OnBoot = configMACs(cfg), &ob
	var ips []string
	if g.Type == "lxc" {
		keys := make([]string, 0, len(cfg))
		for k := range cfg {
			if strings.HasPrefix(k, "net") {
				keys = append(keys, k)
			}
		}
		sort.Strings(keys)
		for _, k := range keys {
			v, _ := cfg[k].(string)
			for _, f := range strings.Split(v, ",") {
				if ip, ok := strings.CutPrefix(f, "ip="); ok && ip != "dhcp" && ip != "manual" {
					ips = append(ips, strings.Split(ip, "/")[0])
				}
			}
		}
		if len(ips) > 0 || g.Status != "running" {
			return ips
		}
		var ifs []struct {
			Name string `json:"name"`
			Inet string `json:"inet"`
		}
		if a.get(ctx, path+"/interfaces", &ifs) == nil {
			for _, i := range ifs {
				if i.Name != "lo" && i.Inet != "" {
					ips = append(ips, strings.Split(i.Inet, "/")[0])
				}
			}
		}
		return ips
	}
	agent := fmt.Sprint(cfg["agent"])
	if g.Status != "running" || !(strings.HasPrefix(agent, "1") || strings.Contains(agent, "enabled=1")) {
		return nil
	}
	var res struct {
		Result []struct {
			Name string `json:"name"`
			IPs  []struct {
				Addr string `json:"ip-address"`
				Type string `json:"ip-address-type"`
			} `json:"ip-addresses"`
		} `json:"result"`
	}
	if a.get(ctx, path+"/agent/network-get-interfaces", &res) == nil {
		for _, i := range res.Result {
			for _, ip := range i.IPs {
				if ip.Type == "ipv4" && !strings.HasPrefix(ip.Addr, "127.") {
					ips = append(ips, ip.Addr)
				}
			}
		}
	}
	return ips
}

// configMACs: the MACs of a guest's network cards ("net0: virtio=BC:24:11:…,bridge=vmbr0" for VMs,
// "net0: name=eth0,hwaddr=BC:24:11:…,…" for containers).
func configMACs(cfg map[string]any) []string {
	keys := make([]string, 0, len(cfg))
	for k := range cfg {
		if strings.HasPrefix(k, "net") && len(k) > 3 && k[3] >= '0' && k[3] <= '9' {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	var out []string
	for _, k := range keys {
		v, _ := cfg[k].(string)
		for _, f := range strings.Split(v, ",") {
			_, val, ok := strings.Cut(f, "=")
			if !ok || len(val) != 17 || strings.Count(val, ":") != 5 {
				continue
			}
			out = append(out, strings.ToLower(val))
		}
	}
	return out
}
