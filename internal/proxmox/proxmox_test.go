package proxmox

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	fp := strings.Repeat("AB:", 31) + "AB"
	s, err := Parse("name=a token=u@pve!t=sec=ret url=https://192.0.2.1:8006#" + fp + " url=https://192.0.2.2:8006 ; name=b token=x@pam!y=z url=https://192.0.2.9:8006")
	if err != nil {
		t.Fatal(err)
	}
	if len(s) != 2 || s[0].Secret != "sec=ret" || len(s[0].Endpoints) != 2 || s[0].Endpoints[0].Fingerprint == nil || s[0].Endpoints[1].Fingerprint != nil {
		t.Fatalf("parsed %+v", s)
	}
	for _, bad := range []string{"name=a url=https://x", "name=a token=nobang=1 url=https://x", "name=a token=u@p!t=s url=http://x", "name=a token=u@p!t=s url=https://x#zz", "foo"} {
		if _, err := Parse(bad); err == nil {
			t.Errorf("%q should fail", bad)
		}
	}
}

func TestFetchPinnedAndIPs(t *testing.T) {
	mux := http.NewServeMux()
	reply := func(path, body string) {
		mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "PVEAPIToken=u@pve!t=s" {
				http.Error(w, "no", 401)
				return
			}
			w.Write([]byte(`{"data":` + body + `}`))
		})
	}
	reply("/api2/json/cluster/status", `[{"type":"cluster","name":"c"},{"type":"node","name":"n1","ip":"10.0.0.1","online":1}]`)
	reply("/api2/json/cluster/resources", `[{"vmid":101,"name":"web","type":"lxc","node":"n1","status":"running","hastate":"started"},
		{"vmid":102,"name":"dhcp-ct","type":"lxc","node":"n1","status":"running"},
		{"vmid":200,"name":"vm","type":"qemu","node":"n1","status":"running"},
		{"vmid":900,"name":"tpl","type":"qemu","node":"n1","status":"stopped","template":1}]`)
	reply("/api2/json/nodes/n1/lxc/101/config", `{"net0":"name=eth0,bridge=vmbr0,ip=10.0.0.10/24,gw=10.0.0.254"}`)
	reply("/api2/json/nodes/n1/lxc/102/config", `{"net0":"name=eth0,ip=dhcp"}`)
	reply("/api2/json/nodes/n1/lxc/102/interfaces", `[{"name":"lo","inet":"127.0.0.1/8"},{"name":"eth0","inet":"10.0.0.11/24"}]`)
	reply("/api2/json/nodes/n1/qemu/200/config", `{"agent":"1,fstrim_cloned_disks=1"}`)
	reply("/api2/json/nodes/n1/qemu/200/agent/network-get-interfaces", `{"result":[{"name":"eth0","ip-addresses":[{"ip-address":"10.0.0.12","ip-address-type":"ipv4"},{"ip-address":"fe80::1","ip-address-type":"ipv6"}]}]}`)
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()
	sum := sha256.Sum256(srv.Certificate().Raw)
	good, _ := Parse("name=c token=u@pve!t=s url=" + srv.URL + "#" + hex.EncodeToString(sum[:]))
	bad, _ := Parse("name=c token=u@pve!t=s url=" + srv.URL + "#" + strings.Repeat("00", 32))

	c, _ := New(good, "")
	cl := c.FetchAll(context.Background())[0]
	if cl.Error != "" {
		t.Fatal(cl.Error)
	}
	got := map[int]string{}
	for _, g := range cl.Guests {
		got[g.VMID] = strings.Join(g.IPs, ",") + "|" + g.HA
	}
	want := map[int]string{101: "10.0.0.10|started", 102: "10.0.0.11|", 200: "10.0.0.12|"}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("guest %d = %q, want %q", k, got[k], v)
		}
	}
	if _, ok := got[900]; ok || len(cl.Nodes) != 1 || !cl.Nodes[0].Online {
		t.Errorf("templates skipped / nodes: %+v %+v", got, cl.Nodes)
	}
	c2, _ := New(bad, "")
	if e := c2.FetchAll(context.Background())[0].Error; !strings.Contains(e, "fingerprint") {
		t.Errorf("wrong pin must fail, got %q", e)
	}
}
