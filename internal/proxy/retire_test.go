package proxy

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"io"
	"math/big"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Privasys/platform-gateway/internal/quarantine"
	"github.com/Privasys/platform-gateway/internal/routetable"
)

// namedEnclave is a TLS server that answers every 4-byte message with its own
// 4-byte name, so a test can tell which enclave a connection reaches.
func namedEnclave(t *testing.T, name string) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				buf := make([]byte, 4)
				for {
					if _, err := io.ReadFull(c, buf); err != nil {
						return
					}
					if _, err := c.Write([]byte(name)); err != nil {
						return
					}
				}
			}()
		}
	}()
	return ln.Addr().String()
}

// retireGateway is a gateway wired as cmd/gateway wires it: a retired route
// takes its open connections with it.
func retireGateway(t *testing.T, table *routetable.Table) (*Gateway, *quarantine.Tracker) {
	t.Helper()
	tracker := quarantine.NewTracker()
	table.OnRetired(func(old routetable.Route) { tracker.CutRetired(old.SNI, old.Target()) })
	g := New(table, "", time.Second, 30*time.Second, 32768, nil)
	g.SetTracker(tracker)
	return g, tracker
}

// spliceTo opens a spliced connection for spliceTestHost through g.
func spliceTo(t *testing.T, g *Gateway) *tls.Conn {
	t.Helper()
	server, client := net.Pipe()
	g.wg.Add(1)
	go g.handleConn(server)
	tc := tls.Client(client, &tls.Config{ServerName: spliceTestHost, NextProtos: []string{"privasys-ratls/1"}, InsecureSkipVerify: true})
	t.Cleanup(func() { tc.Close() })
	tc.SetDeadline(time.Now().Add(10 * time.Second))
	if err := tc.Handshake(); err != nil {
		t.Fatalf("handshake: %v", err)
	}
	return tc
}

// ask sends one message and returns the name of the enclave that answered.
func ask(tc *tls.Conn) (string, error) {
	tc.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := tc.Write([]byte("who?")); err != nil {
		return "", err
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(tc, buf); err != nil {
		return "", err
	}
	return string(buf), nil
}

// mustBeClosed fails unless the connection has been closed by the gateway.
func mustBeClosed(t *testing.T, tc *tls.Conn, when string) {
	t.Helper()
	tc.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, err := tc.Read(make([]byte, 4))
	if err == nil {
		t.Fatalf("%s: the old connection still answers", when)
	}
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatalf("%s: the old connection was left open", when)
	}
}

// A host that moves to another upstream takes its open spliced connections
// with it: a client that keeps its connection must not go on reaching the
// place the host has left, and a new connection reaches the new place.
func TestRetiredRouteCutsOpenSplice(t *testing.T) {
	first, second := namedEnclave(t, "old."), namedEnclave(t, "new.")
	table := routetable.New()
	g, tracker := retireGateway(t, table)
	table.Update([]routetable.Route{{SNI: spliceTestHost, Upstream: first}}, "v1")

	tc := spliceTo(t, g)
	if got, err := ask(tc); err != nil || got != "old." {
		t.Fatalf("before the move: %q, %v", got, err)
	}

	// The host moves.
	table.Update([]routetable.Route{{SNI: spliceTestHost, Upstream: second}}, "v2")
	mustBeClosed(t, tc, "after the move")
	if got, err := ask(tc); err == nil {
		t.Fatalf("after the move the old connection reached %q", got)
	}

	fresh := spliceTo(t, g)
	if got, err := ask(fresh); err != nil || got != "new." {
		t.Fatalf("a new connection after the move: %q, %v", got, err)
	}
	if n := tracker.Open(spliceTestHost); n != 1 {
		t.Fatalf("tracked connections = %d, want only the new one", n)
	}

	// The host leaves the table for good (no grace period here): the
	// connection to the new place is cut too.
	table.SetRemovalGrace(0)
	table.Update(nil, "v3")
	mustBeClosed(t, fresh, "after the host left the table")
}

// A table update that leaves a host's route where it was closes nothing.
func TestUnchangedRouteKeepsOpenSplice(t *testing.T) {
	upstream := namedEnclave(t, "same")
	table := routetable.New()
	g, tracker := retireGateway(t, table)
	route := routetable.Route{SNI: spliceTestHost, Upstream: upstream, AttestationPolicy: []byte(`{"expected_oids":{"1.2.3":"aa"}}`)}
	table.Update([]routetable.Route{route}, "v1")
	tc := spliceTo(t, g)
	if got, err := ask(tc); err != nil || got != "same" {
		t.Fatalf("%q, %v", got, err)
	}

	// Another host appears, and this one is sent again unchanged.
	table.Update([]routetable.Route{route, {SNI: "other.apps.example.org", Upstream: upstream}}, "v2")

	if got, err := ask(tc); err != nil || got != "same" {
		t.Fatalf("after an update that moved nothing: %q, %v", got, err)
	}
	if n := tracker.Open(spliceTestHost); n != 1 {
		t.Fatalf("tracked connections = %d, want 1", n)
	}
}

// A change of attestation policy alone closes the open connections of the
// route: they were accepted under the old policy, and the new one only means
// something once they are gone. The client reconnects, once.
func TestPolicyChangeCutsOpenSplice(t *testing.T) {
	upstream := namedEnclave(t, "same")
	table := routetable.New()
	g, tracker := retireGateway(t, table)
	route := routetable.Route{SNI: spliceTestHost, Upstream: upstream}
	table.Update([]routetable.Route{route}, "v1")
	tc := spliceTo(t, g)
	if got, err := ask(tc); err != nil || got != "same" {
		t.Fatalf("%q, %v", got, err)
	}

	withPolicy := route
	withPolicy.AttestationPolicy = []byte(`{"expected_oids":{"1.3.6.1.4.1.65230.4.1":"aa"}}`)
	table.Update([]routetable.Route{withPolicy}, "v2")
	mustBeClosed(t, tc, "after the policy change")

	fresh := spliceTo(t, g)
	if got, err := ask(fresh); err != nil || got != "same" {
		t.Fatalf("a new connection under the new policy: %q, %v", got, err)
	}
	if n := tracker.Open(spliceTestHost); n != 1 {
		t.Fatalf("tracked connections = %d, want only the new one", n)
	}

	// The same policy sent again closes nothing.
	table.Update([]routetable.Route{withPolicy, {SNI: "other.apps.example.org", Upstream: upstream}}, "v3")
	if got, err := ask(fresh); err != nil || got != "same" {
		t.Fatalf("after the same policy again: %q, %v", got, err)
	}
}

// A route that drops out of one answer from the control plane and is back in
// the next closes nothing: the connection stays usable throughout, although no
// new connection finds a route while the host is missing.
func TestRouteBlinkKeepsOpenSplice(t *testing.T) {
	upstream := namedEnclave(t, "same")
	table := routetable.New()
	g, tracker := retireGateway(t, table)
	route := routetable.Route{SNI: spliceTestHost, Upstream: upstream}
	other := routetable.Route{SNI: "other.apps.example.org", Upstream: upstream}
	table.Update([]routetable.Route{route, other}, "v1")
	tc := spliceTo(t, g)
	if got, err := ask(tc); err != nil || got != "same" {
		t.Fatalf("%q, %v", got, err)
	}

	// Missing from one answer.
	table.Update([]routetable.Route{other}, "v2")
	table.Sweep()
	if got, err := ask(tc); err != nil || got != "same" {
		t.Fatalf("while the route is missing: %q, %v", got, err)
	}
	if _, ok := table.Lookup(spliceTestHost); ok {
		t.Fatal("a missing host still has a route for new connections")
	}

	// Back where it was.
	table.Update([]routetable.Route{route, other}, "v3")
	table.Sweep()
	if got, err := ask(tc); err != nil || got != "same" {
		t.Fatalf("after the route came back: %q, %v", got, err)
	}
	if n := tracker.Open(spliceTestHost); n != 1 {
		t.Fatalf("tracked connections = %d, want 1", n)
	}
}

// countingEnclave is a TLS server that counts the 4-byte messages it
// receives and answers each with "ok.."; received reports the count.
func countingEnclave(t *testing.T) (addr string, received func() int64) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var n atomic.Int64
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				buf := make([]byte, 4)
				for {
					if _, err := io.ReadFull(c, buf); err != nil {
						return
					}
					n.Add(1)
					if _, err := c.Write([]byte("ok..")); err != nil {
						return
					}
				}
			}()
		}
	}()
	return ln.Addr().String(), n.Load
}

// Once a route update that moves a host has returned, nothing a client
// writes on its old connection reaches the place the host has left, not even
// a message written at once. Without a move the same message arrives.
func TestRouteMoveStopsForwardingBeforeUpdateReturns(t *testing.T) {
	const trials = 256
	settle := 10 * time.Millisecond

	for _, move := range []bool{true, false} {
		oldAddr, received := countingEnclave(t)
		newAddr, _ := countingEnclave(t)
		for i := 0; i < trials; i++ {
			table := routetable.New()
			g, _ := retireGateway(t, table)
			table.Update([]routetable.Route{{SNI: spliceTestHost, Upstream: oldAddr}}, "v1")
			tc := spliceTo(t, g)
			if got, err := ask(tc); err != nil || got != "ok.." {
				t.Fatalf("trial %d before the update: %q, %v", i, got, err)
			}
			before := received()

			if move {
				table.Update([]routetable.Route{{SNI: spliceTestHost, Upstream: newAddr}}, "v2")
			} else {
				table.Update([]routetable.Route{{SNI: spliceTestHost, Upstream: oldAddr}, {SNI: "other.apps.example.org", Upstream: newAddr}}, "v2")
			}
			// Written at once; whether the write itself fails is not the point.
			tc.SetWriteDeadline(time.Now().Add(time.Second))
			_, _ = tc.Write([]byte("late"))

			if move {
				time.Sleep(settle)
				if got := received(); got != before {
					t.Fatalf("trial %d: the old upstream received %d message(s) written after the move", i, got-before)
				}
			} else {
				deadline := time.Now().Add(5 * time.Second)
				for received() == before && time.Now().Before(deadline) {
					time.Sleep(time.Millisecond)
				}
				if received() != before+1 {
					t.Fatalf("trial %d without a move: the upstream received %d message(s), want 1", i, received()-before)
				}
			}
			tc.Close()
		}
	}
}
