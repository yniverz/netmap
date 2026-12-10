package probe

import (
	"strings"
	"testing"
)

func TestParseRoute(t *testing.T) {
	in := "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n" +
		"eth0\t00000000\t0108090A\t0003\t0\t0\t0\t00000000\t0\t0\t0\n" +
		"eth0\t0008090A\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n"
	if got := parseRoute(strings.NewReader(in)); got != "10.9.8.1" {
		t.Fatalf("got %q", got)
	}
}

func TestParseARP(t *testing.T) {
	in := "IP address       HW type     Flags       HW address            Mask     Device\n" +
		"10.9.8.23        0x1         0x2         02:00:5E:10:20:30     *        eth0\n" +
		"10.9.8.99        0x1         0x0         00:00:00:00:00:00     *        eth0\n" +
		"100.90.0.2       0x1         0x2         aa:bb:cc:dd:ee:ff     *        wt0\n"
	got := parseARP(strings.NewReader(in))
	if len(got) != 1 || got[0].IP != "10.9.8.23" || got[0].MAC != "02:00:5e:10:20:30" {
		t.Fatalf("got %+v", got)
	}
}

func TestParseNetBirdStatus(t *testing.T) {
	raw := `{"management":{"url":"https://control.example.com:443","connected":true},"signal":{"url":"https://signal.example.com:443"},
	"relays":{"details":[{"uri":"stun:relay.example.com:3478"},{"uri":"rels://relay.example.com:443"}]},"publicKey":"x"}`
	n := ParseNetBirdStatus([]byte(raw))
	if n == nil || n.Management != "https://control.example.com:443" || len(n.Relays) != 2 {
		t.Fatalf("got %+v", n)
	}
	if ParseNetBirdStatus([]byte(`{"management":{"url":""}}`)) != nil {
		t.Fatal("empty status should be nil")
	}
}
