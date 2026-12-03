package checks

import "testing"

func hops(ips ...string) []Hop {
	var h []Hop
	for i, ip := range ips {
		h = append(h, Hop{TTL: i + 1, IP: ip})
	}
	return h
}

func TestNormalizeOfflinePeer(t *testing.T) {
	// an offline NetBird peer: the local wt0 answers "unreachable" from the own address for every TTL
	var ips []string
	for i := 0; i < 20; i++ {
		ips = append(ips, "100.90.59.4")
	}
	r := Route{Target: "100.90.51.187", Hops: hops(ips...)}
	if !r.Normalize() || len(r.Hops) != 1 || r.Reached {
		t.Fatalf("got %d hops, reached %v", len(r.Hops), r.Reached)
	}
}

func TestNormalizeUnreachableEndsPath(t *testing.T) {
	h := hops("10.0.4.1", "159.48.39.1", "81.95.2.1", "81.95.2.1")
	h[2].Unreachable = true
	r := Route{Target: "203.0.113.9", Hops: h}
	if !r.Normalize() || len(r.Hops) != 3 || r.Reached || r.Error == "" {
		t.Fatalf("%+v", r)
	}
}

func TestNormalizeKeepsNormalRoutes(t *testing.T) {
	r := Route{Target: "94.237.24.167", Reached: true, Hops: hops("10.0.4.1", "159.48.39.1", "", "81.95.2.1", "94.237.24.167")}
	if r.Normalize() || len(r.Hops) != 5 || !r.Reached {
		t.Fatalf("a normal route must stay as it is: %+v", r)
	}
}
