package analyst

import (
	"strings"
	"testing"

	"github.com/yniverz/netmap/internal/model"
)

func testModel() *model.Model {
	return &model.Model{
		Containers: []model.Container{{ID: "s1", Kind: "site", Label: "Lakeside", PublicName: "home.example.com"},
			{ID: "h1", Kind: "host", Label: "rack-node-1", In: "s1"}},
		Nodes: []*model.Node{
			{ID: "p1", Kind: "peer", Label: "gw-lake-1", PeerID: "abcdefghij0123456789", IP: "100.64.0.7", DNS: "gw-lake-1.mesh.example.net",
				OS: "linux", In: "s1", PublicIP: "203.0.113.9"},
			{ID: "p2", Kind: "peer", Label: "Alice-Laptop", IP: "100.64.0.9", OS: "darwin"},
			{ID: "d1", Kind: "device", Label: "fileserver", Address: "10.20.0.5", In: "h1"},
		},
		Networks: []model.Network{{ID: "n1", Name: "Lake0", Routers: []string{"abcdefghij0123456789"},
			Resources: []model.Resource{{Name: "lake-lan", Address: "10.20.0.0/24"}}}},
		Services: []model.Service{{Domain: "files.example.com", Auth: "sso"}},
	}
}

func TestPseudonymizeRoundTrip(t *testing.T) {
	p := NewPseudonymizer(testModel(), []string{"vpn.example.org"}, "Lake uplink check", "Lake direct (vpn.example.org)")
	p.AddName("host", "lakecluster", "a Proxmox cluster")
	in := "gw-lake-1 (mesh) lost 30% to fileserver 10.20.0.5; Alice-Laptop 100.64.0.9 roamed; " +
		"files.example.com and api.example.com slow; route via p cb007109.dip.isp.example (203.0.113.9); " +
		"peer abcdefghij0123456789 (gw-lake-1.mesh.example.net) in Lakeside / rack-node-1; user bob@example.com; 1.1.1.1 fine; " +
		"subnet 10.20.0.0/24 at 22:43:10; hop core1.lakeside-ix.example (192.0.2.77); Lake uplink check down; Lake direct (vpn.example.org) slow; backup on lakecluster"
	out := p.Apply(in)
	for _, leak := range []string{"gw-lake-1", "fileserver", "10.20.0.5", "Alice", "100.64.0.9", "example.com", "203.0.113.9",
		"cb007109", "abcdefghij", "Lakeside", "rack-node-1", "bob@", "Lake uplink", "Lake direct", "vpn.example", "lakecluster"} {
		if strings.Contains(strings.ToLower(out), strings.ToLower(leak)) {
			t.Errorf("%q leaked: %s", leak, out)
		}
	}
	for _, keep := range []string{"1.1.1.1", "22:43:10", "30%"} {
		if !strings.Contains(out, keep) {
			t.Errorf("%q should stay: %s", keep, out)
		}
	}
	legend := p.Legend()
	if !strings.Contains(legend, "routing peer (gateway) of ⟦net:") || strings.Contains(legend, "Lake0") {
		t.Errorf("legend: %s", legend)
	}
	back, ms, unk := p.Restore(out)
	if len(unk) > 0 {
		t.Fatalf("unknown tokens %v", unk)
	}
	for _, want := range []string{"gw-lake-1 (mesh)", "fileserver 10.20.0.5", "Alice-Laptop 100.64.0.9", "files.example.com", "bob@example.com"} {
		if !strings.Contains(back, want) {
			t.Errorf("restored text misses %q: %s", want, back)
		}
	}
	var linked bool
	for _, m := range ms {
		linked = linked || m.Real == "fileserver" && m.Node == "d1"
	}
	if !linked {
		t.Errorf("mentions %+v", ms)
	}
	// a model writing a token slightly differently still gets it restored
	if got, _, _ := p.Restore("[[host:1]] and ⟦host 1⟧ and ⟦host:1⟧⟧"); strings.Contains(got, "host") || strings.Contains(got, "⟧") {
		t.Errorf("loose tokens: %s", got)
	}
	if _, _, unk := p.Restore("⟦host:999⟧"); len(unk) != 1 {
		t.Errorf("an invented token must be reported")
	}
}

func TestScrubSecrets(t *testing.T) {
	in := `Authorization: Bearer abcDEF1234567890xyz token=s3cr3tv4lue https://user:pw@example.com/x ` +
		`key Zm9vYmFyYmF6cXV4MTIzNDU2Nzg5MGFiY2RlZmdoaWprbG1u and tower-node-01.long-domain-name.example.com stays`
	out := ScrubSecrets(in)
	for _, leak := range []string{"abcDEF1234567890xyz", "s3cr3tv4lue", "user:pw", "Zm9vYmFy"} {
		if strings.Contains(out, leak) {
			t.Errorf("%q leaked: %s", leak, out)
		}
	}
	if !strings.Contains(out, "tower-node-01.long-domain-name.example.com") {
		t.Errorf("host name scrubbed: %s", out)
	}
}

func TestParseResult(t *testing.T) {
	r := ParseResult("Sure!\n```json\n{\"summary\":\"x\",\"cause\":\"y\",\"confidence\":\"Medium\",\"evidence\":[\"a\"],\"next_steps\":[]}\n```")
	if r.Summary != "x" || r.Confidence != "medium" || r.Unparsed {
		t.Fatalf("%+v", r)
	}
	r = ParseResult("no json here")
	if !r.Unparsed || r.Confidence != "unclear" || r.Cause != "no json here" {
		t.Fatalf("%+v", r)
	}
}

func TestParseLocal(t *testing.T) {
	l, err := ParseLocal("local", "url=http://192.0.2.4:11434 model=m:27b num_ctx=32768 think=off pseudonymize=off")
	if err != nil || l.NumCtx != 32768 || l.Think || l.Pseudo || l.API != "ollama" {
		t.Fatalf("%+v %v", l, err)
	}
	if l.MaxPromptChars() <= 0 || l.MaxPromptChars() > 32768*3/2 {
		t.Fatalf("max chars %d", l.MaxPromptChars())
	}
	if _, err := ParseLocal("local", "model=x"); err == nil {
		t.Fatal("url is required")
	}
}
