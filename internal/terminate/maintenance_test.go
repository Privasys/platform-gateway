package terminate

import (
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Privasys/platform-gateway/internal/routetable"
)

// silentUpstream is an address that counts the connections it receives and
// answers nothing: an enclave that must not be contacted.
func silentUpstream(t *testing.T) (string, *atomic.Int64) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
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
	return ln.Addr().String(), &conns
}

func inMaintenance(r routetable.Route, message string) routetable.Route {
	r.State = routetable.StateMaintenance
	r.Maintenance = &routetable.Maintenance{Until: time.Now().Add(10 * time.Minute), App: "Shop", Message: message}
	return r
}

// For an app in maintenance the gateway answers itself, with the owner's
// notice, and opens no connection to the enclave.
func TestMaintenanceAnswersWithoutTouchingTheEnclave(t *testing.T) {
	addr, conns := silentUpstream(t)
	route := inMaintenance(routetable.Route{SNI: quarantineTestHost, Upstream: addr}, "Back at <ten>.")
	table := routetable.New()
	table.Update([]routetable.Route{route}, "v1")
	h := newTestHandler(t, table.Lookup)

	tc, br := terminatedClient(t, h, route)
	resp, body := roundTrip(t, tc, br, mustRequest(t, http.MethodGet, "text/html"))
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("status %d, want 503", resp.StatusCode)
	}
	if !strings.Contains(body, "Maintenance in progress") || !strings.Contains(body, "Back at &lt;ten&gt;.") || !strings.Contains(body, "Shop is being updated") {
		t.Fatalf("body:\n%s", body)
	}
	if resp.Header.Get("Cache-Control") != "no-store" || resp.Header.Get("Retry-After") == "" || !strings.Contains(resp.Header.Get("Content-Security-Policy"), "default-src 'none'") || len(resp.Header.Values("Set-Cookie")) != 0 {
		t.Fatalf("headers: %v", resp.Header)
	}

	// An API call, from an allowed origin, gets JSON it can read.
	tc2, br2 := terminatedClient(t, h, route)
	req := mustRequest(t, http.MethodPost, "application/json")
	req.Header.Set("Origin", "https://chat.privasys.org")
	resp, body = roundTrip(t, tc2, br2, req)
	if resp.StatusCode != http.StatusServiceUnavailable || !strings.Contains(body, `"error":"maintenance"`) || resp.Header.Get("Access-Control-Allow-Origin") != "https://chat.privasys.org" {
		t.Fatalf("API answer: status %d, origin %q, body %s", resp.StatusCode, resp.Header.Get("Access-Control-Allow-Origin"), body)
	}

	time.Sleep(100 * time.Millisecond)
	if n := conns.Load(); n != 0 {
		t.Fatalf("the gateway opened %d connections to an enclave in maintenance", n)
	}
}

// Maintenance begins and ends without closing or misrouting anything: a
// connection kept from before gets the notice on its next request and no
// request reaches the enclave meanwhile; once it is over, the app answers.
func TestMaintenanceBeginsAndEndsOnTheLiveTable(t *testing.T) {
	up, hits := upstreamCounter(t)
	active := routetable.Route{SNI: quarantineTestHost, Upstream: up.Listener.Addr().String()}
	table := routetable.New()
	retired := 0
	table.OnRetired(func(routetable.Route) { retired++ })
	table.Update([]routetable.Route{active}, "v1")
	h := New(Options{
		TLSConfig:    newTestHandler(t, nil).tlsConfig,
		InsecureSkip: true,
		Lookup:       table.Lookup,
		Superseded:   table.Superseded,
	})

	tc, br := terminatedClient(t, h, active)
	if resp, body := roundTrip(t, tc, br, mustRequest(t, http.MethodGet, "text/html")); resp.StatusCode != http.StatusOK || body != "from enclave" {
		t.Fatalf("before: status %d body %q", resp.StatusCode, body)
	}

	table.Update([]routetable.Route{inMaintenance(active, "Deploying.")}, "v2")
	if resp, body := roundTrip(t, tc, br, mustRequest(t, http.MethodGet, "text/html")); resp.StatusCode != http.StatusServiceUnavailable || !strings.Contains(body, "Deploying.") {
		t.Fatalf("during: status %d body %q", resp.StatusCode, body)
	}
	if hits.Load() != 1 {
		t.Fatalf("during maintenance the enclave served %d requests, want still 1", hits.Load())
	}

	table.Update([]routetable.Route{active}, "v3")
	live, _ := table.Lookup(quarantineTestHost)
	tc2, br2 := terminatedClient(t, h, live)
	if resp, body := roundTrip(t, tc2, br2, mustRequest(t, http.MethodGet, "text/html")); resp.StatusCode != http.StatusOK || body != "from enclave" {
		t.Fatalf("after: status %d body %q", resp.StatusCode, body)
	}
	if retired != 0 {
		t.Fatalf("entering and leaving maintenance retired %d routes", retired)
	}

	// A notice whose end has passed is not shown: the app is served.
	expired := inMaintenance(active, "Old notice.")
	expired.Maintenance.Until = time.Now().Add(-time.Second)
	table.Update([]routetable.Route{expired}, "v4")
	live, _ = table.Lookup(quarantineTestHost)
	tc3, br3 := terminatedClient(t, h, live)
	if resp, body := roundTrip(t, tc3, br3, mustRequest(t, http.MethodGet, "text/html")); resp.StatusCode != http.StatusOK || body != "from enclave" {
		t.Fatalf("with an ended notice: status %d body %q", resp.StatusCode, body)
	}
}
