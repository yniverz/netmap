package geo

import "testing"

func TestFromName(t *testing.T) {
	for name, want := range map[string]string{
		"ae0-30.cr10.muc03.carrier.example":       "Munich",
		"ae12-472.fra20.backbone.example":         "Frankfurt",
		"ffm-b11-link.ip.transit.example":         "Frankfurt",
		"r1-fra1-po1.de.net.cloud.example":        "Frankfurt",
		"de-cix-frankfurt.as64500.example":        "Frankfurt",
		"ipv4.de-cix.ams.nl.as64500.example.com":  "Amsterdam",
		"f-ed11-i.F.DE.NET.DTAG.DE":               "Frankfurt",
		"m-ec4-i.M.DE.NET.DTAG.DE":                "Munich",
		"xe-1-0-0.defra1.provider.example":        "Frankfurt",
		"be2813.ccr41.ham01.atlas.example.net":    "Hamburg",
		"Düsseldorf-gw.example":                   "", // the registrable domain only: no hint
		"core1.duesseldorf.provider.example":      "Düsseldorf",
		"ae1.edge7.london1.transit.example.co.uk": "London", // digits stripped
		"p3e9bf563.dip0.t-ipconnect.example":      "",
		"one.one.one.one":                         "",
		"75.90.209.31.fixed.carrier.example":      "",
		"ham.example":                             "", // the domain itself never counts
		"xe-0.frankfurt.ham.example":              "Frankfurt",
	} {
		c, _, ok := FromName(name)
		got := ""
		if ok {
			got = c.Name
		}
		if got != want {
			t.Errorf("%s: got %q, want %q", name, got, want)
		}
	}
}

func TestPlausible(t *testing.T) {
	fra, _ := Lookup("Frankfurt")
	ams, _ := Lookup("Amsterdam")
	// a probe near Stuttgart (made-up point): Frankfurt ~150 km, Amsterdam ~520 km
	lat, lon := 48.7, 9.2
	if !Plausible(fra, lat, lon, 2.0) {
		t.Error("Frankfurt at 2 ms should be possible")
	}
	if Plausible(ams, lat, lon, 2.0) {
		t.Error("Amsterdam at 2 ms is impossible")
	}
	if !Plausible(ams, lat, lon, 9.0) {
		t.Error("Amsterdam at 9 ms is possible")
	}
	if !Plausible(ams, lat, lon, 0) {
		t.Error("no measurement rules nothing out")
	}
}

func TestOverride(t *testing.T) {
	o, err := ParseOverride("203.0.113.0/24", "fra")
	if err != nil || o.City.Name != "Frankfurt" || !o.Matches("203.0.113.9", "") || o.Matches("203.0.114.1", "") {
		t.Fatalf("prefix override: %+v %v", o, err)
	}
	o, err = ParseOverride("*.transit.example", "Somewhere 50.5, -3.25")
	if err != nil || o.City.Name != "Somewhere" || o.City.Lat != 50.5 || o.City.Lon != -3.25 || !o.Matches("192.0.2.1", "R1.Transit.Example.") {
		t.Fatalf("pattern override: %+v %v", o, err)
	}
	if _, err := ParseOverride("192.0.2.1", "Atlantis"); err == nil {
		t.Fatal("unknown city without coordinates must fail")
	}
}

func TestPublic(t *testing.T) {
	for ip, want := range map[string]bool{"192.0.2.1": true, "10.1.2.3": false, "100.68.1.1": false, "172.19.255.1": false, "fe80::1": false, "2001:db8::1": true, "x": false} {
		if Public(ip) != want {
			t.Errorf("Public(%s) != %v", ip, want)
		}
	}
}
