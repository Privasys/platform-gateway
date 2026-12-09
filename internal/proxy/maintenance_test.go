package proxy

import (
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Privasys/platform-gateway/internal/routetable"
)

// An attested client's connection for an app in maintenance is refused before
// anything is opened to the enclave.
func TestMaintenanceRefusesSpliceWithoutDialing(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var conns atomic.Int64
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			conns.Add(1)
			c.Close()
		}
	}()

	table := routetable.New()
	table.Update([]routetable.Route{{
		SNI: spliceTestHost, Upstream: ln.Addr().String(), State: routetable.StateMaintenance,
		Maintenance: &routetable.Maintenance{Until: time.Now().Add(10 * time.Minute), Message: "Deploying."},
	}}, "v1")
	g := New(table, "", time.Second, time.Second, 32768, nil)

	if err := spliceHandshake(t, g); err == nil {
		t.Fatal("the handshake for an app in maintenance succeeded")
	}
	time.Sleep(100 * time.Millisecond)
	if n := conns.Load(); n != 0 {
		t.Fatalf("the gateway opened %d connections to an enclave in maintenance", n)
	}

	// Maintenance over: the connection is spliced again.
	table.Update([]routetable.Route{{SNI: spliceTestHost, Upstream: ln.Addr().String()}}, "v2")
	_ = spliceHandshake(t, g)
	deadline := time.Now().Add(3 * time.Second)
	for conns.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if conns.Load() == 0 {
		t.Fatal("after maintenance the enclave was not dialed")
	}
}
