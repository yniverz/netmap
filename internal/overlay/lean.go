package overlay

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/yniverz/netmap/internal/geo"
	"go.yaml.in/yaml/v3"
)

// Lean is the short overlay format: only what NetBird and Proxmox can't know, no layout and no placement
// netmap can work out itself. It is expanded into a full Overlay at model-build time, with the live data
// (model.expandLean). Recognised by a top-level "sites" or "hosts_outside_netbird" key.
type Lean struct {
	Title        string
	Sites        []LeanSite
	Hosts        []LeanHost
	Extend       []LeanExtend
	NoPing       []string
	EntryPublic  []string
	EntryMesh    string
	ServiceHints map[string]ServiceHint
	Flows        []LeanFlow
	Checks       []Check
	CheckAt      []string // per check: the box reference after "at" (resolved when expanded)
	CheckFrom    []string // per check: where it runs from ("" = the core's site, "all", or a site name)
	// Anchors: internet reference hosts every probe pings (default 1.1.1.1, 9.9.9.9, 8.8.8.8)
	Anchors []string
	// Roles: host name -> infra | intermittent | client | ignore (overrides the derived role)
	Roles map[string]string
	// HopLocations: where routers are, when their names don't say it (or say it wrong) – for the Geo route map
	HopLocations []geo.Override
}

// LeanSite: a site is a NetBird network; its subnet resources give the address range.
type LeanSite struct {
	Name       string
	Network    string `yaml:"netbird_network"`
	Note       string `yaml:"note"`
	PublicName string `yaml:"public_name"` // DNS name the site is reached by from outside (see Box.PublicName)
	// PublicCheck: how probes test the site's public address – "ping" (default) or "tcp <port>"
	PublicCheck string `yaml:"public_check"`
	// Location: where the site is ("52.52, 13.40"), for the route map
	Location LatLon `yaml:"location"`
}

// LeanHost is something neither NetBird nor Proxmox knows. With an address inside a site's range it lands
// there; Site places it explicitly; outside every site it's external (Group puts it in a named box).
type LeanHost struct {
	ID      string
	Label   string `yaml:"label"`
	Address string `yaml:"address"`
	Kind    string `yaml:"kind"`
	Note    string `yaml:"note"`
	Sub     string `yaml:"subtitle"`
	Site    string `yaml:"in_site"` // a NetBird site, when the address doesn't place it
	Group   string `yaml:"in_box"`  // outside every site: the top-row box to show it in
	Monitor *bool  `yaml:"monitor"`
	Proxy   string `yaml:"proxy_cluster"` // an instance of this NetBird proxy cluster runs here (see Box.ProxyCluster)
}

// LeanExtend adds to a box netmap knows (a Proxmox guest or a NetBird peer), by name.
type LeanExtend struct {
	Name       string
	Label      string   `yaml:"label"`
	Sub        string   `yaml:"subtitle"`
	Note       string   `yaml:"note"`
	Address    string   `yaml:"address"`
	Site       string   `yaml:"in_box"`          // a peer outside every NetBird network: the box to put it in
	Parts      []string `yaml:"services_inside"` // services running inside it, addressed as <name>/<service>
	Proxy      string   `yaml:"netbird_proxy"`   // which of those services is the NetBird reverse proxy
	Peers      []string `yaml:"peers_inside"`    // NetBird peers running inside it (sidecars)
	Hidden     bool     `yaml:"hidden"`
	PublicName string   `yaml:"public_name"`   // DNS name the box is reached by from outside (see Box.PublicName)
	Cluster    string   `yaml:"proxy_cluster"` // an instance of this NetBird proxy cluster runs here (see Box.ProxyCluster)
	Location   LatLon   `yaml:"location"`      // with in_box: where that site is, for the route map
}

// LeanFlow: hops written as "from → to (kind)"; either side may be a list "[a, b]".
type LeanFlow struct {
	Name string
	Hops [][]string // expanded [from, to, kind], references not yet resolved
}

func isLean(b []byte) bool {
	var n yaml.Node
	if yaml.Unmarshal(b, &n) != nil || len(n.Content) == 0 || n.Content[0].Kind != yaml.MappingNode {
		return false
	}
	for i := 0; i+1 < len(n.Content[0].Content); i += 2 {
		if k := n.Content[0].Content[i].Value; k == "sites" || k == "hosts_outside_netbird" {
			return true
		}
	}
	return false
}

// strict checks a mapping node's keys against the allowed ones.
func strict(n *yaml.Node, where string, allowed ...string) error {
	if n.Kind != yaml.MappingNode {
		return fmt.Errorf("overlay: %s must be a mapping", where)
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		k := n.Content[i].Value
		ok := false
		for _, a := range allowed {
			ok = ok || a == k
		}
		if !ok {
			return fmt.Errorf("overlay: %s: unknown key %q", where, k)
		}
	}
	return nil
}

// pairs walks a mapping node in file order.
func pairs(n *yaml.Node, where string, f func(key string, val *yaml.Node) error) error {
	if n.Kind != yaml.MappingNode {
		return fmt.Errorf("overlay: %s must be a mapping", where)
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if err := f(n.Content[i].Value, n.Content[i+1]); err != nil {
			return err
		}
	}
	return nil
}

var (
	hopRe   = regexp.MustCompile(`^\s*(.+?)\s*(?:→|->)\s*(.+?)\s*(?:\((\w+)\))?\s*$`)
	checkRe = regexp.MustCompile(`^(ping|tcp|http)\s+(\S+)\s+as\s+"([^"]+)"(?:\s+at\s+(.+?))?(?:\s+from\s+(\S+))?\s*$`)
	pubRe   = regexp.MustCompile(`^(ping|tcp \d{1,5})$`)
)

func refList(s string) []string {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		var out []string
		for _, x := range strings.Split(s[1:len(s)-1], ",") {
			if x = strings.TrimSpace(x); x != "" {
				out = append(out, x)
			}
		}
		return out
	}
	return []string{s}
}

func parseLean(b []byte) (*Lean, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(b, &doc); err != nil {
		return nil, fmt.Errorf("overlay: %w", err)
	}
	root := doc.Content[0]
	if err := strict(root, "overlay", "title", "sites", "hosts_outside_netbird", "add_to_known_boxes", "peers_without_ping",
		"public_entry", "service_hints", "traffic_outside_netbird", "extra_checks", "anchors", "roles", "hop_locations"); err != nil {
		return nil, err
	}
	l := &Lean{ServiceHints: map[string]ServiceHint{}, Roles: map[string]string{}}
	err := pairs(root, "overlay", func(key string, v *yaml.Node) error {
		switch key {
		case "title":
			l.Title = v.Value
		case "sites":
			return pairs(v, "sites", func(name string, sv *yaml.Node) error {
				if err := strict(sv, "site "+name, "netbird_network", "note", "public_name", "public_check", "location"); err != nil {
					return err
				}
				s := LeanSite{Name: name}
				if err := sv.Decode(&s); err != nil {
					return err
				}
				s.Name = name
				if s.PublicCheck != "" && !pubRe.MatchString(s.PublicCheck) {
					return fmt.Errorf("overlay: site %q: public_check is \"ping\" or \"tcp <port>\"", name)
				}
				if s.Network == "" {
					return fmt.Errorf("overlay: site %q needs netbird_network (the NetBird network that is this site)", name)
				}
				l.Sites = append(l.Sites, s)
				return nil
			})
		case "hosts_outside_netbird":
			return pairs(v, "hosts_outside_netbird", func(id string, hv *yaml.Node) error {
				if err := strict(hv, "host "+id, "label", "address", "kind", "note", "subtitle", "in_site", "in_box", "monitor", "proxy_cluster"); err != nil {
					return err
				}
				var h LeanHost
				if err := hv.Decode(&h); err != nil {
					return err
				}
				h.ID = id
				l.Hosts = append(l.Hosts, h)
				return nil
			})
		case "add_to_known_boxes":
			return pairs(v, "add_to_known_boxes", func(name string, ev *yaml.Node) error {
				if err := strict(ev, "add_to_known_boxes "+name, "label", "subtitle", "note", "address", "in_box", "services_inside", "netbird_proxy", "peers_inside", "hidden", "public_name", "proxy_cluster", "location"); err != nil {
					return err
				}
				var e LeanExtend
				if err := ev.Decode(&e); err != nil {
					return err
				}
				e.Name = name
				l.Extend = append(l.Extend, e)
				return nil
			})
		case "peers_without_ping":
			return v.Decode(&l.NoPing)
		case "anchors":
			if err := v.Decode(&l.Anchors); err != nil {
				return fmt.Errorf("overlay: anchors: a list of addresses")
			}
		case "roles":
			if err := v.Decode(&l.Roles); err != nil {
				return fmt.Errorf("overlay: roles: name: infra|intermittent|client|ignore")
			}
			for n, r := range l.Roles {
				switch r {
				case "infra", "intermittent", "client", "ignore":
				default:
					return fmt.Errorf("overlay: roles: %s: %q is not infra, intermittent, client or ignore", n, r)
				}
			}
		case "hop_locations":
			return pairs(v, "hop_locations", func(match string, hv *yaml.Node) error {
				if hv.Kind != yaml.ScalarNode {
					return fmt.Errorf("overlay: hop_locations %q: a city (\"Frankfurt\") or \"<name> <latitude>, <longitude>\"", match)
				}
				o, err := geo.ParseOverride(match, hv.Value)
				if err != nil {
					return fmt.Errorf("overlay: %w", err)
				}
				l.HopLocations = append(l.HopLocations, o)
				return nil
			})
		case "public_entry":
			if err := strict(v, "public_entry", "path", "mesh_direct_to"); err != nil {
				return err
			}
			var e struct {
				Public []string `yaml:"path"`
				Mesh   string   `yaml:"mesh_direct_to"`
			}
			if err := v.Decode(&e); err != nil {
				return err
			}
			l.EntryPublic, l.EntryMesh = e.Public, e.Mesh
		case "service_hints":
			return pairs(v, "service_hints", func(domain string, hv *yaml.Node) error {
				if err := strict(hv, "service_hints "+domain, "continues_to", "note", "monitor", "used_by", "backend_check"); err != nil {
					return err
				}
				var h struct {
					ContinuesTo []string `yaml:"continues_to"`
					Note        string   `yaml:"note"`
					Monitor     *bool    `yaml:"monitor"`
					UsedBy      []string `yaml:"used_by"`
					Backend     *bool    `yaml:"backend_check"`
				}
				if err := hv.Decode(&h); err != nil {
					return err
				}
				l.ServiceHints[domain] = ServiceHint{Then: h.ContinuesTo, Note: h.Note, Monitor: h.Monitor, UsedBy: h.UsedBy, BackendCheck: h.Backend}
				return nil
			})
		case "traffic_outside_netbird":
			return pairs(v, "traffic_outside_netbird", func(name string, fv *yaml.Node) error {
				var lines []string
				if err := fv.Decode(&lines); err != nil {
					return fmt.Errorf("overlay: flow %q: a list of \"from → to (kind)\" lines", name)
				}
				f := LeanFlow{Name: name}
				for _, line := range lines {
					m := hopRe.FindStringSubmatch(line)
					if m == nil {
						return fmt.Errorf("overlay: flow %q: %q is not \"from → to (kind)\"", name, line)
					}
					kind := m[3]
					if kind == "" {
						kind = "mesh"
					}
					for _, a := range refList(m[1]) {
						for _, b := range refList(m[2]) {
							f.Hops = append(f.Hops, []string{a, b, kind})
						}
					}
				}
				l.Flows = append(l.Flows, f)
				return nil
			})
		case "extra_checks":
			var lines []string
			if err := v.Decode(&lines); err != nil {
				return fmt.Errorf("overlay: extra_checks: a list of `kind target as \"name\" [at box]` lines")
			}
			for _, line := range lines {
				m := checkRe.FindStringSubmatch(strings.TrimSpace(line))
				if m == nil {
					return fmt.Errorf("overlay: check %q is not `ping|tcp|http <target> as \"<name>\" [at <box>] [from all|<site>]`", line)
				}
				c := Check{Kind: m[1], Target: m[2], Name: m[3]}
				if c.Kind == "tcp" {
					i := strings.LastIndex(c.Target, ":")
					p, err := strconv.Atoi(c.Target[i+1:])
					if i < 0 || err != nil {
						return fmt.Errorf("overlay: check %q: tcp needs host:port", c.Name)
					}
					c.Target, c.Port = c.Target[:i], p
				}
				l.Checks = append(l.Checks, c)
				l.CheckAt = append(l.CheckAt, m[4])
				l.CheckFrom = append(l.CheckFrom, m[5])
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return l, nil
}
