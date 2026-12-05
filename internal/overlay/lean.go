package overlay

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Lean is the short overlay format: only what NetBird and Proxmox can't know, no layout and no placement
// netmap can work out itself. It is expanded into a full Overlay at model-build time, with the live data
// (model.expandLean). Recognised by a top-level "sites" or "hosts" key.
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
}

// LeanSite: a site is a NetBird network; its subnet resources give the address range.
type LeanSite struct {
	Name    string
	Network string `yaml:"network"`
	Note    string `yaml:"note"`
}

// LeanHost is something neither NetBird nor Proxmox knows. With an address inside a site's range it lands
// there; Site places it explicitly; outside every site it's external (Group puts it in a named box).
type LeanHost struct {
	ID      string
	Label   string `yaml:"label"`
	Address string `yaml:"address"`
	Kind    string `yaml:"kind"`
	Note    string `yaml:"note"`
	Sub     string `yaml:"sub"`
	Site    string `yaml:"site"`
	Group   string `yaml:"group"`
	Monitor *bool  `yaml:"monitor"`
}

// LeanExtend adds to a box netmap knows (a Proxmox guest or a NetBird peer), by name.
type LeanExtend struct {
	Name    string
	Label   string   `yaml:"label"`
	Sub     string   `yaml:"sub"`
	Note    string   `yaml:"note"`
	Address string   `yaml:"address"`
	Site    string   `yaml:"site"`  // a peer outside every NetBird network: the box to put it in
	Parts   []string `yaml:"parts"` // services inside it, addressed as <name>/<part>
	Proxy   string   `yaml:"proxy"` // which part is the NetBird reverse proxy
	Peers   []string `yaml:"peers"` // NetBird peers running inside it (sidecars)
	Hidden  bool     `yaml:"hidden"`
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
		if k := n.Content[0].Content[i].Value; k == "sites" || k == "hosts" {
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
	checkRe = regexp.MustCompile(`^(ping|tcp|http)\s+(\S+)\s+as\s+"([^"]+)"(?:\s+at\s+(.+?))?\s*$`)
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
	if err := strict(root, "overlay", "title", "sites", "hosts", "extend", "no_ping", "entry", "service_hints", "flows", "checks"); err != nil {
		return nil, err
	}
	l := &Lean{ServiceHints: map[string]ServiceHint{}}
	err := pairs(root, "overlay", func(key string, v *yaml.Node) error {
		switch key {
		case "title":
			l.Title = v.Value
		case "sites":
			return pairs(v, "sites", func(name string, sv *yaml.Node) error {
				if err := strict(sv, "site "+name, "network", "note"); err != nil {
					return err
				}
				s := LeanSite{Name: name}
				if err := sv.Decode(&s); err != nil {
					return err
				}
				s.Name = name
				if s.Network == "" {
					return fmt.Errorf("overlay: site %q needs a network (the NetBird network that is this site)", name)
				}
				l.Sites = append(l.Sites, s)
				return nil
			})
		case "hosts":
			return pairs(v, "hosts", func(id string, hv *yaml.Node) error {
				if err := strict(hv, "host "+id, "label", "address", "kind", "note", "sub", "site", "group", "monitor"); err != nil {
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
		case "extend":
			return pairs(v, "extend", func(name string, ev *yaml.Node) error {
				if err := strict(ev, "extend "+name, "label", "sub", "note", "address", "site", "parts", "proxy", "peers", "hidden"); err != nil {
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
		case "no_ping":
			return v.Decode(&l.NoPing)
		case "entry":
			if err := strict(v, "entry", "public", "mesh"); err != nil {
				return err
			}
			var e struct {
				Public []string `yaml:"public"`
				Mesh   string   `yaml:"mesh"`
			}
			if err := v.Decode(&e); err != nil {
				return err
			}
			l.EntryPublic, l.EntryMesh = e.Public, e.Mesh
		case "service_hints":
			return pairs(v, "service_hints", func(domain string, hv *yaml.Node) error {
				if err := strict(hv, "service_hints "+domain, "then", "note", "monitor"); err != nil {
					return err
				}
				var h ServiceHint
				if err := hv.Decode(&h); err != nil {
					return err
				}
				l.ServiceHints[domain] = h
				return nil
			})
		case "flows":
			return pairs(v, "flows", func(name string, fv *yaml.Node) error {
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
		case "checks":
			var lines []string
			if err := v.Decode(&lines); err != nil {
				return fmt.Errorf("overlay: checks: a list of `kind target as \"name\" [at box]` lines")
			}
			for _, line := range lines {
				m := checkRe.FindStringSubmatch(strings.TrimSpace(line))
				if m == nil {
					return fmt.Errorf("overlay: check %q is not `ping|tcp|http <target> as \"<name>\" [at <box>]`", line)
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
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return l, nil
}
