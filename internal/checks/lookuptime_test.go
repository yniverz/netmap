package checks

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// slowDNS answers name with 127.0.0.1 after delay (a public resolver's cache miss).
func slowDNS(t *testing.T, name string, delay time.Duration) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			var p dnsmessage.Parser
			h, err := p.Start(buf[:n])
			if err != nil {
				continue
			}
			q, err := p.Question()
			if err != nil {
				continue
			}
			time.Sleep(delay)
			b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: h.ID, Response: true, Authoritative: true})
			b.StartQuestions()
			b.Question(q)
			b.StartAnswers()
			if q.Name.String() == name && q.Type == dnsmessage.TypeA {
				b.AResource(dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60}, dnsmessage.AResource{A: [4]byte{127, 0, 0, 1}})
			}
			out, _ := b.Finish()
			pc.WriteTo(out, addr)
		}
	}()
	return pc.LocalAddr().String()
}

// a slow name lookup must not count as delay on the path: TCP and backend checks time the connection only
func TestLookupTimeLeftOut(t *testing.T) {
	t.Cleanup(func() { SetDNS(nil) })
	if err := SetDNS([]string{slowDNS(t, "slow.example.", 120*time.Millisecond)}); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	defer srv.Close()
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	p, _ := strconv.Atoi(port)

	start := time.Now()
	r := Run(context.Background(), Spec{ID: "t", Kind: TCP, Target: "slow.example", Port: p})
	if r.Received == 0 || time.Since(start) < 120*time.Millisecond {
		t.Fatalf("tcp via the slow resolver: %+v", r)
	}
	if r.Med > 60 || r.Max > 60 {
		t.Errorf("tcp timing includes the lookup: med %.1f ms max %.1f ms", r.Med, r.Max)
	}
	d, status, err := backendCheck(context.Background(), "http://slow.example:"+port+"/", "")
	if err != nil || status != 204 {
		t.Fatalf("backend: %v %d", err, status)
	}
	if d > 60*time.Millisecond {
		t.Errorf("backend timing includes the lookup: %s", d)
	}
	// a failing lookup still fails the check
	r = Run(context.Background(), Spec{ID: "n", Kind: TCP, Target: "missing.example", Port: p})
	if r.Received != 0 || r.Error == "" {
		t.Errorf("unknown name should fail: %+v", r)
	}
}
