// Package analyst explains incidents with a language model: netmap gathers the evidence, scrubs secrets,
// optionally replaces every name and address with a token (and puts them back in the answer), and asks a
// backend – a local OpenAI-compatible/Ollama endpoint or Claude Code through a separate worker – for a
// short, text-only analysis. The model never gets tools that act on anything.
package analyst

import (
	"encoding/hex"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strings"

	"github.com/yniverz/netmap/internal/model"
)

// ---------------------------------------------------------------- secrets

var secretRes = []*regexp.Regexp{
	regexp.MustCompile(`(?i)\b(bearer|token|basic)\s+[A-Za-z0-9._~+/=-]{12,}`),
	regexp.MustCompile(`(?i)\b([a-z0-9_-]*(?:key|token|secret|password|passwd|pwd|auth|signature|sig|cookie|session)[a-z0-9_-]*)\s*[=:]\s*"?[^\s",;&]{6,}`),
	regexp.MustCompile(`(?i)(https?://)[^/\s:@]+:[^/\s@]+@`), // credentials in URLs
	regexp.MustCompile(`-----BEGIN [A-Z ]+-----[\s\S]*?-----END [A-Z ]+-----`),
	regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`), // JWT
	// long random-looking strings (base64/hex/url-safe): API keys, setup keys, hashes
	regexp.MustCompile(`\b[A-Za-z0-9+/_-]{32,}={0,2}`),
}

// ScrubSecrets replaces anything that looks like a credential with ⟦secret⟧. It runs for every backend,
// local ones included.
func ScrubSecrets(s string) string {
	for i, re := range secretRes {
		switch i {
		case 0:
			s = re.ReplaceAllString(s, "$1 ⟦secret⟧")
		case 1:
			s = re.ReplaceAllString(s, "$1=⟦secret⟧")
		case 2:
			s = re.ReplaceAllString(s, "$1⟦secret⟧@")
		case 5:
			s = re.ReplaceAllStringFunc(s, func(m string) string {
				if looksRandom(m) {
					return "⟦secret⟧"
				}
				return m
			})
		default:
			s = re.ReplaceAllString(s, "⟦secret⟧")
		}
	}
	return s
}

// looksRandom: mixed letters and digits, no long dictionary-like runs (keeps long hostnames and paths).
func looksRandom(s string) bool {
	if strings.Count(s, "-")+strings.Count(s, ".") > 3 { // a hostname or slug
		return false
	}
	var digits, upper, lower int
	for _, r := range s {
		switch {
		case r >= '0' && r <= '9':
			digits++
		case r >= 'A' && r <= 'Z':
			upper++
		case r >= 'a' && r <= 'z':
			lower++
		}
	}
	return digits >= 4 && (upper+lower) >= 8
}

// ---------------------------------------------------------------- pseudonyms

// Entity is one real thing that gets a token.
type Entity struct {
	Token string `json:"token"`
	Real  string `json:"real"`
	Kind  string `json:"kind"`           // site | host | net | dom | ip | user | id
	Note  string `json:"note,omitempty"` // what it is, in real names (pseudonymised for the legend)
	Node  string `json:"node,omitempty"` // map box id, for links in the answer
}

// Pseudonymizer replaces names and addresses consistently within one analysis and maps them back.
type Pseudonymizer struct {
	ents    map[string]*Entity // lower-case real string -> entity
	byToken map[string]*Entity
	alias   map[string]string // lower-case variant (FQDN, peer id) -> lower-case real key
	count   map[string]int
	used    map[string]bool // tokens that appeared in pseudonymised text
	suffix  []string        // own registrable domains (example.com)
	keep    map[string]bool // public addresses that stay readable (well-known resolvers)
	nameRe  *regexp.Regexp
	dirty   bool
}

var (
	ipv4Re   = regexp.MustCompile(`\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}(?:/\d{1,2})?\b`)
	ipv6Re   = regexp.MustCompile(`(?i)\b(?:[0-9a-f]{1,4}:){2,7}(?::|[0-9a-f]{1,4})(?:/\d{1,3})?|(?i)\b(?:[0-9a-f]{1,4}:){1,6}:(?:[0-9a-f]{1,4}(?::[0-9a-f]{1,4}){0,5})?`)
	emailRe  = regexp.MustCompile(`(?i)\b[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}\b`)
	xidRe    = regexp.MustCompile(`\b[0-9a-v]{20}\b`) // NetBird object ids
	hostRe   = regexp.MustCompile(`(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}\b`)
	tokenRe  = regexp.MustCompile(`⟦([a-z]+):([A-Za-z0-9]+)⟧`)
	looseRe  = regexp.MustCompile(`(?:⟦|\[\[?)\s*(site|host|net|dom|ip|user|id|check)\s*[: ]\s*([A-Za-z0-9]+)\s*(?:⟧+|\]\]?)`)
	wellKnow = []string{"1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112", "208.67.222.222"}
)

// synthetic map labels netmap makes up itself – they say nothing about the owner
var genericLabels = map[string]bool{"internet": true, "web services": true, "roaming clients": true, "public": true,
	"netbird": true, "server": true, "probe": true, "lan": true, "mesh": true}

// NewPseudonymizer collects every name the map knows: sites, boxes, peers (label, DNS name, id), addresses,
// networks and resources, service domains and zones. extra adds names the map doesn't have (check targets).
func NewPseudonymizer(md *model.Model, extra []string, checkNames ...string) *Pseudonymizer {
	p := &Pseudonymizer{ents: map[string]*Entity{}, byToken: map[string]*Entity{}, alias: map[string]string{}, count: map[string]int{},
		used: map[string]bool{}, keep: map[string]bool{}}
	for _, a := range wellKnow {
		p.keep[a] = true
	}
	if md == nil {
		md = &model.Model{}
	}
	suffixes := map[string]bool{}
	addSuffix := func(d string) {
		d = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(d), "."))
		if strings.Count(d, ".") >= 1 && !strings.Contains(d, " ") {
			parts := strings.Split(d, ".")
			suffixes[strings.Join(parts[len(parts)-2:], ".")] = true
		}
	}
	conts := map[string]*model.Container{}
	for i := range md.Containers {
		conts[md.Containers[i].ID] = &md.Containers[i]
	}
	siteOf := func(in string) string {
		for seen := 0; in != "" && seen < 64; seen++ {
			c := conts[in]
			if c == nil {
				for _, n := range md.Nodes {
					if n.ID == in {
						in = n.In
						break
					}
				}
				if c = conts[in]; c == nil {
					return ""
				}
			}
			if c.Kind == "site" {
				return c.Label
			}
			in = c.In
		}
		return ""
	}
	for _, c := range md.Containers {
		switch c.Kind {
		case "site":
			p.add("site", c.Label, "a site (location with its own LAN)", c.ID)
		default:
			note := "a box on the map"
			if c.Kind == "host" {
				note = "a host"
			}
			if s := siteOf(c.In); s != "" {
				note += " in " + s
			}
			if sub := stripAddrs(c.Sub); sub != "" {
				note += " (" + sub + ")"
			}
			p.add("host", c.Label, note, c.ID)
		}
		if c.PublicName != "" {
			p.add("dom", c.PublicName, "public DNS name of "+c.Label, c.ID)
			addSuffix(c.PublicName)
		}
	}
	routers := map[string][]string{}
	for _, nw := range md.Networks {
		for _, r := range nw.Routers {
			routers[r] = append(routers[r], nw.Name)
		}
	}
	for _, n := range md.Nodes {
		note := nodeNote(n, routers[n.PeerID], routers[n.ID])
		if s := siteOf(n.In); s != "" {
			note += " in " + s
		}
		if n.Kind == "subnet" {
			p.add("net", n.Label, note, n.ID)
		} else {
			p.add("host", n.Label, note, n.ID)
		}
		lk := strings.ToLower(n.Label)
		if n.DNS != "" {
			p.alias[strings.ToLower(n.DNS)] = lk
			p.alias[strings.ToLower(strings.SplitN(n.DNS, ".", 2)[0])] = lk
			addSuffix(n.DNS)
		}
		if n.PeerID != "" {
			p.alias[strings.ToLower(n.PeerID)] = lk
		}
		if n.IP != "" {
			p.add("ip", n.IP, "mesh (NetBird) address of "+n.Label, n.ID)
		}
		if n.Address != "" {
			p.add("ip", n.Address, addrNote(n.Address)+" of "+n.Label, n.ID)
		}
		if n.PublicIP != "" {
			p.add("ip", n.PublicIP, "public address NetBird sees "+n.Label+" connect from", n.ID)
		}
		if h := hostOf(n.Endpoint); h != "" {
			p.add(kindOfHost(h), h, "address of "+n.Label, n.ID)
		}
		if n.PublicName != "" {
			p.add("dom", n.PublicName, "public DNS name of "+n.Label, n.ID)
			addSuffix(n.PublicName)
		}
	}
	for _, nw := range md.Networks {
		p.add("net", nw.Name, "a NetBird network (site routing: LAN reached through its routing peers)", "")
		for _, r := range nw.Resources {
			p.add("net", r.Name, "NetBird resource ("+addrNote(r.Address)+") routed by "+nw.Name, "")
			if r.Address != "" {
				p.add(kindOfHost(r.Address), r.Address, addrNote(r.Address)+" routed by "+nw.Name, "")
			}
		}
	}
	for _, s := range md.Services {
		mode := "web service on the NetBird reverse proxy"
		if s.Auth == "sso" {
			mode += " (SSO)"
		}
		p.add("dom", s.Domain, mode, "")
		addSuffix(s.Domain)
		for _, t := range s.Targets {
			if t.Host != "" {
				p.add(kindOfHost(t.Host), t.Host, "backend of "+s.Domain, t.Node)
			}
		}
	}
	for _, z := range md.Zones {
		p.add("dom", z.Domain, "NetBird DNS zone", "")
		addSuffix(z.Domain)
	}
	for _, e := range extra {
		e = strings.TrimSpace(e)
		if e == "" {
			continue
		}
		p.add(kindOfHost(e), e, "check target", "")
		if kindOfHost(e) == "dom" {
			addSuffix(e)
		}
	}
	for _, n := range checkNames { // free-text names of hand-written checks
		p.add("check", n, "a monitoring check", "")
	}
	for s := range suffixes {
		p.suffix = append(p.suffix, s)
	}
	sort.Strings(p.suffix)
	// names under an own domain are also written without it ("home.direct" for home.direct.example.com)
	for k, e := range p.ents {
		if e.Kind != "dom" {
			continue
		}
		for _, suf := range p.suffix {
			if short, ok := strings.CutSuffix(k, "."+suf); ok && strings.Contains(short, ".") && len(short) >= 5 {
				if _, taken := p.ents[short]; !taken {
					p.alias[short] = k
				}
			}
		}
	}
	return p
}

func nodeNote(n *model.Node, r1, r2 []string) string {
	var b strings.Builder
	switch n.Kind {
	case "peer":
		b.WriteString("NetBird peer")
		if n.OS != "" {
			b.WriteString(" (" + n.OS + ")")
		}
		if r := append(r1, r2...); len(r) > 0 {
			b.WriteString(", routing peer (gateway) of " + strings.Join(uniq(r), ", "))
		}
	case "proxy":
		b.WriteString("NetBird reverse proxy")
	case "service":
		b.WriteString("service")
		if n.Endpoint != "" {
			if _, port, ok := strings.Cut(n.Endpoint, ":"); ok {
				b.WriteString(" on port " + port)
			}
		}
	case "router":
		b.WriteString("router / gateway device")
	case "external":
		b.WriteString("external host (outside the own network)")
	case "subnet":
		b.WriteString("subnet")
	default:
		b.WriteString("device")
	}
	if sub := stripAddrs(n.Sub); sub != "" && n.Kind != "peer" {
		b.WriteString(" (" + sub + ")")
	}
	return b.String()
}

// stripAddrs drops addresses from a description (they would pull more tokens into the legend).
func stripAddrs(s string) string {
	s = ipv4Re.ReplaceAllString(s, "")
	s = ipv6Re.ReplaceAllStringFunc(s, func(m string) string {
		if _, err := netip.ParseAddr(strings.Split(m, "/")[0]); err == nil {
			return ""
		}
		return m
	})
	s = strings.Trim(strings.Join(strings.Fields(s), " "), " ·,:")
	return s
}

func uniq(v []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range v {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func hostOf(endpoint string) string {
	if endpoint == "" {
		return ""
	}
	if i := strings.LastIndex(endpoint, ":"); i > 0 && !strings.Contains(endpoint[:i], ":") {
		return endpoint[:i]
	}
	return endpoint
}

func kindOfHost(h string) string {
	if _, err := netip.ParseAddr(h); err == nil {
		return "ip"
	}
	if _, err := netip.ParsePrefix(h); err == nil {
		return "net"
	}
	return "dom"
}

func addrNote(a string) string {
	pfx, err := netip.ParsePrefix(a)
	if err == nil {
		if pfx.Addr().IsPrivate() {
			return "private subnet"
		}
		return "public subnet"
	}
	ip, err := netip.ParseAddr(a)
	if err != nil {
		return "address"
	}
	switch {
	case ip.Is4() && netip.MustParsePrefix("100.64.0.0/10").Contains(ip):
		return "mesh/CGNAT address"
	case ip.IsPrivate():
		return "LAN address"
	case ip.IsLoopback():
		return "loopback address"
	}
	return "public address"
}

var tokenLetters = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"

func (p *Pseudonymizer) add(kind, real, note, node string) *Entity {
	real = strings.TrimSpace(real)
	k := strings.ToLower(real)
	if real == "" || genericLabels[k] || p.keep[k] {
		return nil
	}
	if kind != "ip" && kind != "net" && len([]rune(real)) < 3 {
		return nil // too short to replace safely
	}
	if e := p.ents[k]; e != nil {
		if e.Note == "" || strings.HasPrefix(e.Note, "check target") {
			e.Note = note
		}
		if e.Node == "" {
			e.Node = node
		}
		return e
	}
	p.count[kind]++
	n := p.count[kind]
	id := fmt.Sprint(n)
	if kind == "site" {
		id = ""
		for x := n; x > 0; x = (x - 1) / 26 {
			id = string(tokenLetters[(x-1)%26]) + id
		}
	}
	e := &Entity{Token: "⟦" + kind + ":" + id + "⟧", Real: real, Kind: kind, Note: note, Node: node}
	p.ents[k] = e
	p.byToken[e.Token] = e
	p.dirty = true
	return e
}

// compile builds the name matcher: every known name, longest first (Go's alternation is leftmost-first).
func (p *Pseudonymizer) compile() {
	if !p.dirty && p.nameRe != nil {
		return
	}
	var names []string
	for k, e := range p.ents {
		if e.Kind == "ip" || (e.Kind == "net" && kindOfHost(e.Real) == "net") {
			continue // addresses go through the address pass
		}
		names = append(names, regexp.QuoteMeta(k))
	}
	for a := range p.alias {
		if len(a) >= 3 {
			names = append(names, regexp.QuoteMeta(a))
		}
	}
	sort.Slice(names, func(i, j int) bool {
		if len(names[i]) != len(names[j]) {
			return len(names[i]) > len(names[j])
		}
		return names[i] < names[j]
	})
	if len(names) == 0 {
		p.nameRe = nil
	} else {
		p.nameRe = regexp.MustCompile(`(?i)(?:` + strings.Join(names, "|") + `)`)
	}
	p.dirty = false
}

func isNameChar(b byte) bool {
	return b == '_' || b == '-' || b >= '0' && b <= '9' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= 0x80
}

// Apply pseudonymises a text: emails, own domains, known names, addresses, NetBird ids.
func (p *Pseudonymizer) Apply(s string) string {
	// emails -> users
	s = emailRe.ReplaceAllStringFunc(s, func(m string) string {
		return p.use(p.add("user", m, "a user account", ""))
	})
	// known names (labels, short peer names)
	p.compile()
	if p.nameRe != nil {
		var b strings.Builder
		last := 0
		for _, loc := range p.nameRe.FindAllStringIndex(s, -1) {
			i, j := loc[0], loc[1]
			if i > 0 && (isNameChar(s[i-1]) || s[i-1] == '.') || j < len(s) && (isNameChar(s[j]) || (s[j] == '.' && j+1 < len(s) && isNameChar(s[j+1]))) {
				continue // part of a longer word or host name
			}
			if inToken(s, i) {
				continue
			}
			e := p.lookup(strings.ToLower(s[i:j]))
			if e == nil {
				continue
			}
			b.WriteString(s[last:i])
			b.WriteString(p.use(e))
			last = j
		}
		b.WriteString(s[last:])
		s = b.String()
	}
	// full host names under an own domain (or known): the whole name becomes one token
	s = hostRe.ReplaceAllStringFunc(s, func(m string) string {
		lm := strings.ToLower(m)
		if e := p.lookup(lm); e != nil {
			return p.use(e)
		}
		if kindOfHost(m) != "dom" {
			return m
		}
		for _, suf := range p.suffix {
			if lm == suf || strings.HasSuffix(lm, "."+suf) {
				return p.use(p.add("dom", m, "a DNS name in an own domain", ""))
			}
		}
		return m
	})
	// addresses
	repl := func(m string) string {
		bare := m
		if i := strings.IndexByte(m, '/'); i > 0 {
			if e := p.ents[strings.ToLower(m)]; e != nil {
				return p.use(e)
			}
			bare = m[:i]
		}
		if p.keep[bare] {
			return m
		}
		ip, err := netip.ParseAddr(bare)
		if err != nil {
			return m
		}
		e := p.ents[strings.ToLower(bare)]
		if e == nil {
			e = p.add("ip", bare, addrNote(bare), "")
		}
		out := p.use(e)
		if bare != m {
			out += m[len(bare):] // keep the prefix length
		}
		_ = ip
		return out
	}
	s = ipv4Re.ReplaceAllStringFunc(s, repl)
	s = ipv6Re.ReplaceAllStringFunc(s, func(m string) string {
		if strings.Count(m, ":") < 2 {
			return m
		}
		return repl(m)
	})
	// IPv4 addresses hidden in reverse-DNS names (p5b0d7e2a.dip0.isp.example, 192-0-2-1.example)
	for k, e := range p.ents {
		if e.Kind != "ip" || !p.used[e.Token] {
			continue
		}
		ip, err := netip.ParseAddr(k)
		if err != nil || !ip.Is4() || ip.IsPrivate() {
			continue
		}
		b := ip.As4()
		for _, form := range []string{hex.EncodeToString(b[:]), fmt.Sprintf("%d-%d-%d-%d", b[0], b[1], b[2], b[3]),
			fmt.Sprintf("%d-%d-%d-%d", b[3], b[2], b[1], b[0])} {
			if strings.Contains(strings.ToLower(s), form) {
				s = regexp.MustCompile(`(?i)\b[a-z0-9.-]*`+regexp.QuoteMeta(form)+`[a-z0-9.-]*\b`).ReplaceAllString(s, e.Token)
			}
		}
	}
	// third-party host names that carry a site's name (an exchange point named after the city)
	for k, e := range p.ents {
		if e.Kind != "site" || len(k) < 5 {
			continue
		}
		re := regexp.MustCompile(`(?i)\b[a-z0-9.-]*` + regexp.QuoteMeta(k) + `[a-z0-9.-]*\.[a-z]{2,}\b`)
		s = re.ReplaceAllStringFunc(s, func(m string) string {
			return p.use(p.add("dom", m, "a third-party host name (contains the name of "+e.Real+")", ""))
		})
	}
	// NetBird object ids
	s = xidRe.ReplaceAllStringFunc(s, func(m string) string {
		if e := p.lookup(m); e != nil {
			return p.use(e)
		}
		return p.use(p.add("id", m, "a NetBird object id", ""))
	})
	return s
}

func inToken(s string, i int) bool {
	open := strings.LastIndex(s[:i], "⟦")
	return open >= 0 && !strings.Contains(s[open:i], "⟧")
}

func (p *Pseudonymizer) lookup(k string) *Entity {
	if e := p.ents[k]; e != nil {
		return e
	}
	if a, ok := p.alias[k]; ok {
		return p.ents[a]
	}
	return nil
}

func (p *Pseudonymizer) use(e *Entity) string {
	if e == nil {
		return ""
	}
	p.used[e.Token] = true
	return e.Token
}

// Legend explains every token used so far (notes pseudonymised too, so they reveal nothing).
func (p *Pseudonymizer) Legend() string {
	var lines []string
	done := map[string]bool{}
	for round := 0; round < 3; round++ {
		var toks []string
		for t := range p.used {
			if !done[t] {
				toks = append(toks, t)
			}
		}
		if len(toks) == 0 {
			break
		}
		for _, t := range toks {
			done[t] = true
			e := p.byToken[t]
			note := e.Note
			if note != "" {
				note = p.Apply(note) // may use further tokens: explained in the next round
			}
			lines = append(lines, t+" = "+note)
		}
	}
	sort.Slice(lines, func(i, j int) bool { return tokenOrder(lines[i]) < tokenOrder(lines[j]) })
	return strings.Join(lines, "\n")
}

func tokenOrder(line string) string {
	m := tokenRe.FindStringSubmatch(line)
	if m == nil {
		return line
	}
	order := map[string]string{"site": "0", "net": "1", "host": "2", "check": "3", "dom": "4", "ip": "5", "user": "6", "id": "7"}
	return order[m[1]] + fmt.Sprintf("%8s", m[2])
}

// AddName registers one more name (e.g. a Proxmox cluster seen in the task list).
func (p *Pseudonymizer) AddName(kind, real, note string) { p.add(kind, real, note, "") }

// Mention is a real thing named in a restored answer.
type Mention struct {
	Real string `json:"real"`
	Node string `json:"node,omitempty"`
}

// Restore puts real names back. Tokens it doesn't know stay as they are and are reported.
func (p *Pseudonymizer) Restore(s string) (string, []Mention, []string) {
	var unknown []string
	seen := map[string]bool{}
	var mentions []Mention
	s = looseRe.ReplaceAllStringFunc(s, func(m string) string {
		sm := looseRe.FindStringSubmatch(m)
		tok := "⟦" + sm[1] + ":" + sm[2] + "⟧"
		e := p.byToken[tok]
		if e == nil {
			unknown = append(unknown, m)
			return m
		}
		if !seen[e.Real] {
			seen[e.Real] = true
			mentions = append(mentions, Mention{Real: e.Real, Node: e.Node})
		}
		return e.Real
	})
	return s, mentions, unknown
}

// Entities returns the mapping (kept on netmap's disk only).
func (p *Pseudonymizer) Entities() []Entity {
	var out []Entity
	for t := range p.used {
		out = append(out, *p.byToken[t])
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Token < out[j].Token })
	return out
}
