package checks

import (
	"context"
	"net"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// fakeDNS answers name with 192.0.2.7 and everything else with NXDOMAIN.
func fakeDNS(t *testing.T, name string) string {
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
			rh := dnsmessage.Header{ID: h.ID, Response: true, Authoritative: true, RCode: dnsmessage.RCodeNameError}
			var answers []dnsmessage.Resource
			if q.Name.String() == name {
				rh.RCode = dnsmessage.RCodeSuccess
				if q.Type == dnsmessage.TypeA {
					answers = append(answers, dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
						Body: &dnsmessage.AResource{A: [4]byte{192, 0, 2, 7}}})
				}
			}
			b := dnsmessage.NewBuilder(nil, rh)
			b.StartQuestions()
			b.Question(q)
			b.StartAnswers()
			for _, a := range answers {
				b.AResource(a.Header, *a.Body.(*dnsmessage.AResource))
			}
			out, _ := b.Finish()
			pc.WriteTo(out, addr)
		}
	}()
	return pc.LocalAddr().String()
}

func resolverAt(addr string) *net.Resolver {
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}}
}

func TestPublicDNSWithLocalFallback(t *testing.T) {
	t.Cleanup(func() { SetDNS(nil); localResolver = net.DefaultResolver })
	localResolver = resolverAt(fakeDNS(t, "local.example."))
	if err := SetDNS([]string{fakeDNS(t, "public.example.")}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if ips, err := lookup4(ctx, "public.example"); err != nil || len(ips) != 1 || ips[0].String() != "192.0.2.7" {
		t.Fatalf("public name: %v %v", ips, err)
	}
	// NXDOMAIN at the public resolver -> asked locally
	if ips, err := lookup4(ctx, "local.example"); err != nil || len(ips) != 1 {
		t.Fatalf("local-only name: %v %v", ips, err)
	}
}

func TestUnreachablePublicDNSDoesNotFallBack(t *testing.T) {
	t.Cleanup(func() { SetDNS(nil); localResolver = net.DefaultResolver })
	localResolver = resolverAt(fakeDNS(t, "local.example."))
	pc, _ := net.ListenPacket("udp", "127.0.0.1:0") // a port nobody listens on
	dead := pc.LocalAddr().String()
	pc.Close()
	SetDNS([]string{dead})
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	// the local resolver would know it – but an unreachable public resolver is what must be reported
	if ips, err := lookup4(ctx, "local.example"); err == nil {
		t.Fatalf("expected an error without fallback, got %v", ips)
	}
}

func TestSetDNSValidates(t *testing.T) {
	t.Cleanup(func() { SetDNS(nil) })
	if err := SetDNS([]string{"dns.example.com"}); err == nil {
		t.Fatal("a hostname as resolver must be rejected")
	}
	if err := SetDNS([]string{"1.1.1.1", " 1.0.0.1 "}); err != nil || len(DNSServers()) != 2 || DNSServers()[0] != "1.1.1.1:53" {
		t.Fatalf("%v %v", err, DNSServers())
	}
}

func TestDNSCheckComparesWithExpected(t *testing.T) {
	addr := fakeDNS(t, "site.example.com.")
	public.Store(resolverAt(addr))
	t.Cleanup(func() { public.Store(nil) })
	ctx := context.Background()
	if r := Run(ctx, Spec{ID: "dns:x", Kind: DNS, Target: "site.example.com", Expect: []string{"198.51.100.1", "192.0.2.7"}}); r.Received != 1 || r.Error != "" {
		t.Fatalf("pointing at one of the expected addresses = up: %+v", r)
	}
	r := Run(ctx, Spec{ID: "dns:x", Kind: DNS, Target: "site.example.com", Expect: []string{"198.51.100.1"}})
	if r.Received != 0 || r.Error != "site.example.com points to 192.0.2.7, expected 198.51.100.1" {
		t.Fatalf("pointing elsewhere = failed, saying where: %+v", r)
	}
}
