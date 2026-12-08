package terminate

import (
	"net/http"
	"testing"
	"time"

	"github.com/Privasys/platform-gateway/internal/routetable"
)

// A browser keeps its connection to the gateway open between requests. When
// the host moves to another upstream in the meantime, the next request on that
// connection must not go to the place the host has left: the connection is
// closed, and a new one reaches the new place.
func TestRetiredRouteClosesKeepAliveConnection(t *testing.T) {
	oldUp, oldHits := upstreamCounter(t)
	newUp, newHits := upstreamCounter(t)
	first := routetable.Route{SNI: quarantineTestHost, Upstream: oldUp.Listener.Addr().String()}
	table := routetable.New()
	table.Update([]routetable.Route{first}, "v1")
	h := newTestHandler(t, table.Lookup)
	table.OnRetired(h.Forget)

	tc, br := terminatedClient(t, h, first)
	if resp, body := roundTrip(t, tc, br, mustRequest(t, http.MethodGet, "")); resp.StatusCode != http.StatusOK || body != "from enclave" {
		t.Fatalf("before the move: status %d body %q", resp.StatusCode, body)
	}
	if oldHits.Load() != 1 {
		t.Fatalf("old upstream served %d, want 1", oldHits.Load())
	}

	// The host moves while the connection sits idle.
	moved := first
	moved.Upstream = newUp.Listener.Addr().String()
	table.Update([]routetable.Route{moved}, "v2")

	// The next request on the kept connection gets no answer from the old
	// place: the gateway closes the connection.
	tc.SetDeadline(time.Now().Add(5 * time.Second))
	req := mustRequest(t, http.MethodGet, "")
	if err := req.Write(tc); err == nil {
		if resp, err := http.ReadResponse(br, req); err == nil {
			t.Fatalf("the kept connection still answered after the move: status %d", resp.StatusCode)
		}
	}
	if oldHits.Load() != 1 {
		t.Fatalf("after the move the old upstream served %d requests, want still 1", oldHits.Load())
	}

	// A new connection is routed afresh.
	live, _ := table.Lookup(quarantineTestHost)
	tc2, br2 := terminatedClient(t, h, live)
	if resp, body := roundTrip(t, tc2, br2, mustRequest(t, http.MethodGet, "")); resp.StatusCode != http.StatusOK || body != "from enclave" {
		t.Fatalf("a new connection after the move: status %d body %q", resp.StatusCode, body)
	}
	if oldHits.Load() != 1 || newHits.Load() != 1 {
		t.Fatalf("served: old %d, new %d; want 1 and 1", oldHits.Load(), newHits.Load())
	}
}
