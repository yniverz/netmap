// Package geo places internet routers on a map: from location hints in their reverse-DNS names (rules in this
// package, a language model for the rest – see internal/llm), checked against physics: an answer can't come back
// faster than light in fibre allows.
package geo

import (
	"fmt"
	"math"
	"net/netip"
	"path"
	"regexp"
	"strconv"
	"strings"
)

// Loc is where a router is.
type Loc struct {
	City
	// Source: own (a site's address), rule (a code in its name), override (overlay hop_locations), llm (a language
	// model read the name), between (an unnamed router between two of one city)
	Source string `json:"source"`
	Detail string `json:"detail,omitempty"` // the matching code, override key, or model
	Conf   string `json:"confidence,omitempty"`
}

// FromName reads a location hint in a reverse-DNS name: a city code or name in any of its labels (digits
// stripped: "muc03" -> muc, "de-fra1" -> fra; "defra" = country + code), Deutsche Telekom's letter scheme
// ("…F.DE.NET.DTAG.DE" = Frankfurt). The registrable domain itself never counts (core-backbone.com, ham.net).
func FromName(name string) (City, string, bool) {
	n := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
	if n == "" {
		return City{}, "", false
	}
	labels := strings.Split(n, ".")
	if len(labels) >= 5 && strings.HasSuffix(n, ".de.net.dtag.de") {
		if c, ok := dtag[labels[len(labels)-5]]; ok {
			return c, "dtag " + strings.ToUpper(labels[len(labels)-5]), true
		}
	}
	keep := len(labels) - 2
	if len(labels) >= 3 && len(labels[len(labels)-1]) == 2 && secondLevel[labels[len(labels)-2]] {
		keep = len(labels) - 3
	}
	// the labels nearest the domain name the site (…cr10.muc03.lwlcom.net); the first ones the interface
	for i := keep - 1; i >= 0; i-- {
		for _, tok := range strings.FieldsFunc(labels[i], func(r rune) bool { return r == '-' || r == '_' }) {
			t := strings.TrimRight(strings.TrimLeft(tok, "0123456789"), "0123456789")
			if len(t) < 3 {
				continue
			}
			if c, ok := codes[t]; ok {
				return c, t, true
			}
			// UN/LOCODE style: country + code ("defra"), only when the country matches
			if len(t) == 5 {
				if c, ok := codes[t[2:]]; ok && strings.EqualFold(c.Country, t[:2]) {
					return c, t, true
				}
			}
		}
	}
	return City{}, "", false
}

// secondLevel: public suffixes of the form <x>.<country> (co.uk), so the registrable domain is three labels.
var secondLevel = map[string]bool{"co": true, "com": true, "net": true, "org": true, "ac": true, "gv": true, "or": true, "ne": true}

// Deutsche Telekom's backbone: <router>.<city letter>.DE.NET.DTAG.DE – only the letters that are certain; the
// rest go to the language model
var dtag = map[string]City{"f": codes["fra"], "m": codes["muc"], "b": codes["ber"]}

// KmPerMs: the farthest a router can be per millisecond of round-trip time (light in fibre ≈ 200 000 km/s, there
// and back).
const KmPerMs = 100.0

// Slack: what a city's coordinates and the site's own position may be off by.
const Slack = 60.0

// Distance in km between two points (haversine).
func Distance(lat1, lon1, lat2, lon2 float64) float64 {
	const r = 6371.0
	p1, p2 := lat1*math.Pi/180, lat2*math.Pi/180
	dp, dl := p2-p1, (lon2-lon1)*math.Pi/180
	a := math.Sin(dp/2)*math.Sin(dp/2) + math.Cos(p1)*math.Cos(p2)*math.Sin(dl/2)*math.Sin(dl/2)
	return 2 * r * math.Asin(math.Min(1, math.Sqrt(a)))
}

// Reach: how far from where it was measured a router answering in rtt ms can be at most.
func Reach(rtt float64) float64 { return rtt*KmPerMs + Slack }

// Plausible: can a router at c answer a probe at (lat, lon) within rtt ms? (A slow answer says nothing: routers
// answer late; only a fast one rules places out.)
func Plausible(c City, lat, lon, rtt float64) bool {
	return rtt <= 0 || Distance(lat, lon, c.Lat, c.Lon) <= Reach(rtt)
}

// Override is one overlay hop_locations entry: which routers (an address, a prefix, or a name pattern like
// "*.example.net") are where.
type Override struct {
	Match  string
	City   City
	prefix netip.Prefix
	addr   netip.Addr
}

// ParseOverride reads `match: value`; value = a city from the table ("Frankfurt", "fra") or a name with
// coordinates ("Somewhere 50.11, 8.68").
func ParseOverride(match, value string) (Override, error) {
	o := Override{Match: strings.TrimSpace(match)}
	if o.Match == "" {
		return o, fmt.Errorf("hop_locations: empty match")
	}
	if p, err := netip.ParsePrefix(o.Match); err == nil {
		o.prefix = p.Masked()
	} else if a, err := netip.ParseAddr(o.Match); err == nil {
		o.addr = a
	} else if _, err := path.Match(strings.ToLower(o.Match), "x"); err != nil {
		return o, fmt.Errorf("hop_locations %q: not an address, prefix or name pattern", o.Match)
	}
	v := strings.TrimSpace(value)
	if c, ok := Lookup(v); ok {
		o.City = c
		return o, nil
	}
	if m := withCoords.FindStringSubmatch(v); m != nil {
		lat, _ := strconv.ParseFloat(m[2], 64)
		lon, _ := strconv.ParseFloat(m[3], 64)
		if lat >= -90 && lat <= 90 && lon >= -180 && lon <= 180 {
			o.City = City{Name: m[1], Lat: lat, Lon: lon}
			return o, nil
		}
	}
	return o, fmt.Errorf("hop_locations %q: %q is no known city – write \"<name> <latitude>, <longitude>\"", o.Match, v)
}

// Matches: does this override apply to the router (address, reverse-DNS name)?
func (o Override) Matches(ip, name string) bool {
	if o.addr.IsValid() || o.prefix.IsValid() {
		a, err := netip.ParseAddr(ip)
		if err != nil {
			return false
		}
		if o.addr.IsValid() {
			return a == o.addr
		}
		return o.prefix.Contains(a)
	}
	if name == "" {
		return false
	}
	ok, _ := path.Match(strings.ToLower(o.Match), strings.ToLower(strings.TrimSuffix(name, ".")))
	return ok
}

// Public: an address that can be placed at all (not private, carrier NAT, link-local, loopback …).
func Public(ip string) bool {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	a = a.Unmap()
	if !a.IsGlobalUnicast() || a.IsPrivate() {
		return false
	}
	return !cgnat.Contains(a)
}

var (
	cgnat      = netip.MustParsePrefix("100.64.0.0/10")
	withCoords = regexp.MustCompile(`^(.*\S)\s+(-?\d+(?:\.\d+)?)\s*,\s*(-?\d+(?:\.\d+)?)$`)
)
