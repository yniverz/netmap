// Package overlay reads the hand-maintained part of the map: where things are, what NetBird
// doesn't know about, and how the boxes are arranged.
package overlay

import (
	"fmt"
	"os"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Overlay is the whole overlay file.
type Overlay struct {
	Title string `yaml:"title"`
	// Internet is the box where exit-node traffic leaves (optional).
	Internet string     `yaml:"internet"`
	Map      *Box       `yaml:"map"`
	Links    [][]string `yaml:"links"`
	Flows    []Flow     `yaml:"flows"`
	Services Services   `yaml:"services"`
	// Extend adds to boxes netmap generates itself (Proxmox nodes and guests), keyed by their
	// name (or VMID): extra label/sub/note, an address, endpoints, chips, children, hidden.
	Extend map[string]*Box `yaml:"extend"`
	// Checks are extra measurements beyond what netmap derives from the map itself
	// (e.g. a site's public address, public DNS resolvers).
	Checks []Check `yaml:"checks"`
	// Lean is set when the file uses the short format (see lean.go); the rest is then empty until
	// model.Build expands it with the live data.
	Lean *Lean `yaml:"-"`
}

// Check is one extra measurement.
type Check struct {
	Name     string `yaml:"name"`
	Kind     string `yaml:"kind"`   // ping | tcp | http
	Target   string `yaml:"target"` // host/IP, or URL for http
	Port     int    `yaml:"port"`
	Box      string `yaml:"box"`      // box the result belongs to (optional)
	Runner   string `yaml:"runner"`   // server (default) | probe
	Interval int    `yaml:"interval"` // seconds, default 60
}

// Box is one rectangle on the map. With children it is a container that lays them out in a
// row or column; without children it is a leaf.
type Box struct {
	ID    string `yaml:"id"`
	Label string `yaml:"label"`
	Sub   string `yaml:"sub"`
	Note  string `yaml:"note"`

	// Container style: site (dashed outline), host (solid), plain (invisible, layout only).
	// Leaf kind: device (default), service (small chip), external, subnet, router, proxy.
	Style string `yaml:"style"`
	Kind  string `yaml:"kind"`
	Dir   string `yaml:"dir"` // row | column (default column)

	// Peer makes this box the NetBird peer with that name.
	Peer string `yaml:"peer"`
	// Resources lists NetBird network resources (by name or address) this box stands for.
	Resources []string `yaml:"resources"`
	// Address: resources with this address (or address/32) are drawn here.
	Address string `yaml:"address"`
	// Endpoints: "host:port" or "host" that service targets map to (more specific than the
	// resource, e.g. one container on a Docker host).
	Endpoints []string `yaml:"endpoints"`

	W    float64 `yaml:"w"`
	H    float64 `yaml:"h"`
	Grow *bool   `yaml:"grow"`
	// Proxmox expands this box into a cluster from the NETMAP_PROXMOX source of that name:
	// nodes with their pinned guests and an "HA guests" area, all read live.
	Proxmox string `yaml:"proxmox"`
	// Chips adds a small box per port that reverse-proxy services or port policies reach on
	// this box (e.g. one per container on a Docker host), unless an endpoint already covers it.
	Chips bool `yaml:"chips"`
	// Hidden drops the box (useful in extend: for guests you don't want on the map).
	Hidden bool `yaml:"hidden"`
	// PublicName: the DNS name this site / server is reached by from outside (e.g. a dynamic DNS name). netmap
	// shows it and checks that it points at the public address NetBird sees the peers connect from.
	PublicName string `yaml:"public_name"`
	// Location: where this site is (latitude, longitude), for the route map
	Location LatLon `yaml:"location"`
	// ProxyCluster: an instance of this NetBird reverse-proxy cluster (its NB_PROXY_DOMAIN) runs on this box, so
	// the cluster's L4 services (mode tcp/udp/tls) listen on the box's address. Several boxes may name the same
	// cluster (redundant instances): each is checked.
	ProxyCluster string `yaml:"proxy_cluster"`
	// Monitor: false switches off the checks netmap would derive for this box (e.g. a peer
	// that blocks all inbound traffic by design).
	Monitor *bool `yaml:"monitor"`
	// Status is set by netmap for generated boxes (e.g. "stopped"); not read from YAML.
	Status string `yaml:"-"`
	// Gap is the space between this box's children in pixels (default 10).
	Gap float64 `yaml:"gap"`

	Children []*Box `yaml:"children"`
}

// Flow is traffic NetBird doesn't describe (port forwards, tunnels, relays …).
type Flow struct {
	Name string     `yaml:"name"`
	Note string     `yaml:"note"`
	Hops [][]string `yaml:"hops"` // [from, to, style]; style: mesh | lan | public | tunnel
}

// Services adds what the NetBird API can't tell about reverse-proxy services.
type Services struct {
	// Entry is the public path from the internet to the proxy, e.g. through a VPS.
	Entry [][]string `yaml:"entry"`
	// MeshEntry is the box mesh peers connect to when they reach services directly.
	MeshEntry string `yaml:"mesh_entry"`
	// Proxy is the box where the NetBird proxy (its embedded peer) lives.
	Proxy string `yaml:"proxy"`
	// Hints per domain: extra hops after the target (e.g. a reverse proxy behind the target).
	Hints map[string]ServiceHint `yaml:"hints"`
}

type ServiceHint struct {
	Then []string `yaml:"then"`
	Note string   `yaml:"note"`
	// Monitor: false = no HTTPS check for this service (it stays on the map)
	Monitor *bool `yaml:"monitor"`
	// UsedBy: the boxes that use an L4 service (its clients – NetBird can't know them). Its derived flow then
	// starts at these boxes instead of the networks its allowed source ranges stand for.
	UsedBy []string `yaml:"used_by"`
	// BackendCheck: false = no direct check of the service's backend (e.g. its firewall only lets the proxy in); the
	// end-to-end check stays
	BackendCheck *bool `yaml:"backend_check"`
}

// Load reads and checks an overlay file. A missing file is not an error (empty overlay).
func Load(path string) (*Overlay, error) {
	if path == "" {
		return &Overlay{}, nil
	}
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return &Overlay{}, nil
	}
	if err != nil {
		return nil, err
	}
	return Parse(b)
}

// Parse decodes overlay YAML strictly (unknown keys are errors, so typos surface).
func Parse(b []byte) (*Overlay, error) {
	if isLean(b) {
		l, err := parseLean(b)
		if err != nil {
			return nil, err
		}
		return &Overlay{Title: l.Title, Lean: l}, nil
	}
	var o Overlay
	dec := yaml.NewDecoder(strings.NewReader(string(b)))
	dec.KnownFields(true)
	if err := dec.Decode(&o); err != nil && err.Error() != "EOF" {
		return nil, fmt.Errorf("overlay: %w", err)
	}
	if err := o.validate(); err != nil {
		return nil, err
	}
	return &o, nil
}

func (o *Overlay) validate() error {
	seen := map[string]bool{}
	var walk func(b *Box, path string) error
	walk = func(b *Box, path string) error {
		if b == nil {
			return fmt.Errorf("overlay: empty box at %s", path)
		}
		if b.Dir != "" && b.Dir != "row" && b.Dir != "column" {
			return fmt.Errorf("overlay: box %s: dir must be row or column", path)
		}
		if b.ID != "" {
			if seen[b.ID] {
				return fmt.Errorf("overlay: duplicate id %q", b.ID)
			}
			seen[b.ID] = true
		}
		for i, c := range b.Children {
			if err := walk(c, fmt.Sprintf("%s/%d", path, i)); err != nil {
				return err
			}
		}
		return nil
	}
	if o.Map != nil {
		if err := walk(o.Map, "map"); err != nil {
			return err
		}
	}
	for i, c := range o.Checks {
		if c.Name == "" || c.Target == "" {
			return fmt.Errorf("overlay: checks[%d] needs name and target", i)
		}
		switch c.Kind {
		case "ping", "http":
		case "tcp":
			if c.Port <= 0 {
				return fmt.Errorf("overlay: check %q (tcp) needs a port", c.Name)
			}
		default:
			return fmt.Errorf("overlay: check %q: kind must be ping, tcp or http", c.Name)
		}
		if c.Runner != "" && c.Runner != "server" && c.Runner != "probe" {
			return fmt.Errorf("overlay: check %q: runner must be server or probe", c.Name)
		}
	}
	for k, e := range o.Extend {
		if e == nil {
			return fmt.Errorf("overlay: extend %q is empty", k)
		}
		for i, c := range e.Children {
			if err := walk(c, fmt.Sprintf("extend/%s/%d", k, i)); err != nil {
				return err
			}
		}
	}
	for i, l := range o.Links {
		if len(l) != 2 {
			return fmt.Errorf("overlay: links[%d] needs exactly two ids", i)
		}
	}
	for _, f := range o.Flows {
		for i, h := range f.Hops {
			if len(h) < 2 || len(h) > 3 {
				return fmt.Errorf("overlay: flow %q hop %d needs [from, to] or [from, to, style]", f.Name, i)
			}
		}
	}
	for i, h := range o.Services.Entry {
		if len(h) < 2 || len(h) > 3 {
			return fmt.Errorf("overlay: services.entry[%d] needs [from, to] or [from, to, style]", i)
		}
	}
	return nil
}

// LatLon is a place on earth: latitude, longitude in degrees. Written "52.5200, 13.4050" or [52.5200, 13.4050].
type LatLon []float64

func (l *LatLon) UnmarshalYAML(n *yaml.Node) error {
	var parts []string
	switch n.Kind {
	case yaml.ScalarNode:
		parts = strings.Split(n.Value, ",")
	case yaml.SequenceNode:
		for _, c := range n.Content {
			parts = append(parts, c.Value)
		}
	default:
		return fmt.Errorf("location: \"latitude, longitude\", e.g. \"52.52, 13.40\"")
	}
	if len(parts) != 2 {
		return fmt.Errorf("location %q: \"latitude, longitude\", e.g. \"52.52, 13.40\"", n.Value)
	}
	lat, e1 := strconv.ParseFloat(strings.TrimSpace(parts[0]), 64)
	lon, e2 := strconv.ParseFloat(strings.TrimSpace(parts[1]), 64)
	if e1 != nil || e2 != nil || lat < -90 || lat > 90 || lon < -180 || lon > 180 {
		return fmt.Errorf("location %q: latitude -90…90, longitude -180…180", n.Value)
	}
	*l = LatLon{lat, lon}
	return nil
}
