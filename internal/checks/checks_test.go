package checks

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
)

func TestTCPAndHTTP(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/fail" {
			w.WriteHeader(502)
			return
		}
		w.WriteHeader(302)
	}))
	defer srv.Close()
	httpClient.Transport = srv.Client().Transport // trust the test certificate
	host, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	p, _ := strconv.Atoi(port)

	r := Run(context.Background(), Spec{ID: "t", Kind: TCP, Target: host, Port: p})
	if r.Loss != 0 || r.Received != 3 || r.Med <= 0 {
		t.Errorf("tcp: %+v", r)
	}
	r = Run(context.Background(), Spec{ID: "h", Kind: HTTP, Target: srv.URL + "/"})
	if r.Loss != 0 || r.Status != 302 || r.CertExpiry.IsZero() {
		t.Errorf("http (redirect = up, not followed): %+v", r)
	}
	r = Run(context.Background(), Spec{ID: "h", Kind: HTTP, Target: srv.URL + "/fail"})
	if r.Loss != 1 || r.Error == "" {
		t.Errorf("http 502 should be down: %+v", r)
	}
	r = Run(context.Background(), Spec{ID: "c", Kind: TCP, Target: "127.0.0.1", Port: 1})
	if r.Loss != 1 || r.Error == "" {
		t.Errorf("closed port should be down: %+v", r)
	}
}

func TestPingLoopback(t *testing.T) {
	r := Run(context.Background(), Spec{ID: "p", Kind: Ping, Target: "127.0.0.1", Count: 3})
	if r.Error != "" && r.Received == 0 {
		t.Skipf("no unprivileged ICMP here: %s", r.Error)
	}
	if r.Received != 3 || r.Loss != 0 || r.Med <= 0 || r.Min > r.Max {
		t.Errorf("ping: %+v", r)
	}
}
