package nbstatus

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// shaped like `netbird status --json` (0.84), addresses from the documentation ranges
const sample = `{"peers":{"total":4,"connected":3,"details":[
 {"fqdn":"vps.example.internal","netbirdIp":"100.64.0.2","publicKey":"x","status":"Connected","lastStatusUpdate":"2026-01-01T10:00:00Z",
  "connectionType":"P2P","iceCandidateType":{"local":"host","remote":"srflx"},"iceCandidateEndpoint":{"local":"10.0.0.30:51820","remote":"203.0.113.7:51820"},
  "relayAddress":"rels://relay.example.com:443","lastWireguardHandshake":"2026-01-01T10:05:00Z","latency":5883616},
 {"fqdn":"laptop.example.internal","netbirdIp":"100.64.0.3","status":"Connected","connectionType":"P2P",
  "iceCandidateType":{"local":"host","remote":"host"},"iceCandidateEndpoint":{"local":"[2001:db8:1::30]:51820","remote":"[2001:db8:2::57e4]:51820"},
  "relayAddress":"rels://relay.example.com:443","lastWireguardHandshake":"2026-01-01T10:05:00Z"},
 {"fqdn":"phone.example.internal","netbirdIp":"100.64.0.4","status":"Connected","connectionType":"Relayed",
  "iceCandidateType":{"local":"","remote":""},"iceCandidateEndpoint":{"local":"","remote":""},
  "relayAddress":"rels://relay.example.com:443","lastWireguardHandshake":"0001-01-01T00:00:00Z"},
 {"fqdn":"away.example.internal","netbirdIp":"100.64.0.5","status":"Idle","connectionType":"-",
  "iceCandidateType":{"local":"","remote":""},"iceCandidateEndpoint":{"local":"","remote":""},"relayAddress":""}
]},"netbirdIp":"100.64.0.30/16"}`

func TestParse(t *testing.T) {
	l, err := Parse([]byte(sample))
	if err != nil || len(l) != 4 {
		t.Fatalf("%v %v", err, l)
	}
	want := map[string]string{"100.64.0.2": "203.0.113.7", "100.64.0.3": "2001:db8:2::57e4", "100.64.0.4": "relay.example.com", "100.64.0.5": ""}
	for ip, w := range want {
		if got := l[ip].UnderlayTarget(); got != w {
			t.Errorf("%s: underlay target %q, want %q", ip, got, w)
		}
	}
	if v := l["100.64.0.2"]; v.LatencyMS < 5.8 || v.LatencyMS > 5.9 || v.RemoteType != "srflx" || v.Handshake.IsZero() {
		t.Errorf("details: %+v", v)
	}
	if !l["100.64.0.4"].Handshake.IsZero() || l["100.64.0.4"].Relay != "relay.example.com" {
		t.Errorf("relayed: %+v", l["100.64.0.4"])
	}
}

func TestReadStale(t *testing.T) {
	p := filepath.Join(t.TempDir(), "status.json")
	os.WriteFile(p, []byte(sample), 0o644)
	if s, err := Read(p, time.Minute); err != nil || len(s.Links) != 4 {
		t.Fatalf("fresh: %v", err)
	}
	old := time.Now().Add(-10 * time.Minute)
	os.Chtimes(p, old, old)
	if _, err := Read(p, time.Minute); err == nil {
		t.Fatal("a stale file must be refused")
	}
}
