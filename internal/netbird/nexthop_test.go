package netbird

import (
	"encoding/json"
	"strings"
	"testing"
)

// only the next-hop header survives reading a target – keys and other headers never reach the snapshot
func TestNextHopDropsSecrets(t *testing.T) {
	var tg ServiceTarget
	raw := `{"host":"10.9.8.5","port":443,"options":{"custom_headers":{"X-Detour-Key":"s3cret","X-Detour-Target":"http://10.9.8.5:3000/x","X-Other":"y"}}}`
	if err := json.Unmarshal([]byte(raw), &tg); err != nil {
		t.Fatal(err)
	}
	if tg.Options.CustomHeaders != "http://10.9.8.5:3000/x" {
		t.Fatalf("got %q", tg.Options.CustomHeaders)
	}
	out, _ := json.Marshal(tg)
	if strings.Contains(string(out), "s3cret") || strings.Contains(string(out), "X-Other") {
		t.Fatalf("secret in snapshot: %s", out)
	}
	var back ServiceTarget
	if err := json.Unmarshal(out, &back); err != nil || back.Options.CustomHeaders != tg.Options.CustomHeaders {
		t.Fatalf("round trip: %v %q", err, back.Options.CustomHeaders)
	}
}
