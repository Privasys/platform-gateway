package proxy

import (
	"crypto/tls"
	"net"
	"testing"
	"time"

	"github.com/Privasys/platform-gateway/internal/routetable"
)

// handshakeHost is handshakeWith for any hostname.
func handshakeHost(g *Gateway, host string, alpns []string) {
	server, client := net.Pipe()
	g.wg.Add(1)
	go g.handleConn(server)
	tc := tls.Client(client, &tls.Config{ServerName: host, NextProtos: alpns, InsecureSkipVerify: true})
	defer tc.Close()
	tc.SetDeadline(time.Now().Add(2 * time.Second))
	_ = tc.Handshake()
}

// An enclave manager's hostname is never terminated: a client without the
// RA-TLS ALPN is refused (neither terminated nor spliced), one with it is
// spliced. An ordinary app hostname still goes to the terminator.
func TestManagerHostnameIsNeverTerminated(t *testing.T) {
	const mgr = "imperial-london-1-mgr.apps.privasys.org"
	const app = "app.apps.privasys.org"
	upstream, got := fakeEnclave(t)
	table := routetable.New()
	table.Update([]routetable.Route{
		{SNI: mgr, Upstream: upstream},
		{SNI: app, Upstream: upstream},
	}, "v1")
	term := &recordingTerminator{calls: make(chan string, 4)}
	g := New(table, "", time.Second, time.Second, 32768, term)

	for _, alpns := range [][]string{nil, {"h2", "http/1.1"}} {
		handshakeHost(g, mgr, alpns)
		if p := path(got, term); p != "" {
			t.Errorf("manager host, ALPN %v: went to %q, want refused", alpns, p)
		}
	}
	handshakeHost(g, mgr, []string{"privasys-ratls/1", "http/1.1"})
	if p := path(got, term); p != "splice" {
		t.Errorf("manager host with the RA-TLS ALPN went to %q, want splice", p)
	}
	handshakeHost(g, app, []string{"h2", "http/1.1"})
	if p := path(got, term); p != "terminate" {
		t.Errorf("app host without the RA-TLS ALPN went to %q, want terminate", p)
	}
}

func TestIsManagerHostname(t *testing.T) {
	for host, want := range map[string]bool{
		"imperial-london-1-mgr.apps.privasys.org":  true,
		"IMPERIAL-LONDON-1-MGR.apps.privasys.org.": true,
		"m1-mgr.apps.privasys.org":                 true,
		"app.apps.privasys.org":                    false,
		"mgr.apps.privasys.org":                    false,
		"app.m1-mgr.privasys.org":                  false,
		"":                                         false,
	} {
		if got := isManagerHostname(host); got != want {
			t.Errorf("%q: %v, want %v", host, got, want)
		}
	}
}
