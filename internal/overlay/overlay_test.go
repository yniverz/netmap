package overlay

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParseErrors(t *testing.T) {
	bad := map[string]string{
		"unknown key":  "map: {labl: x}",
		"duplicate id": "map: {children: [{id: a}, {id: a}]}",
		"bad dir":      "map: {dir: diagonal}",
		"bad link":     "links: [[a]]",
		"bad hop":      "flows: [{name: f, hops: [[a]]}]",
	}
	for name, src := range bad {
		if _, err := Parse([]byte(src)); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestLoadMissingIsEmpty(t *testing.T) {
	o, err := Load(filepath.Join(t.TempDir(), "nope.yaml"))
	if err != nil || o == nil || o.Map != nil {
		t.Fatalf("missing file should give an empty overlay, got %v %v", o, err)
	}
}

func TestExampleParses(t *testing.T) {
	b, err := os.ReadFile("../../examples/overlay.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(b); err != nil {
		t.Fatal(err)
	}
}
