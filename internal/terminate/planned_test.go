package terminate

import (
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Privasys/platform-gateway/internal/routetable"
)

const htmlAccept = "text/html,application/xhtml+xml,*/*;q=0.8"

// deadUpstream is an address nothing listens on.
func deadUpstream(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

func plannedRoute(upstream string, until time.Time) routetable.Route {
	return routetable.Route{SNI: quarantineTestHost, Upstream: upstream, Planned: &routetable.PlannedWork{
		Until: until, App: "Payroll <b>", StatusURL: "https://status.example.org/@/acme/payroll/",
	}}
}

func TestAnAppThatCannotBeReachedDuringPlannedWorkGetsThePage(t *testing.T) {
	route := plannedRoute(deadUpstream(t), time.Now().Add(20*time.Minute))
	tc, br := terminatedClient(t, newTestHandler(t, nil), route)
	resp, body := roundTrip(t, tc, br, mustRequest(t, http.MethodGet, htmlAccept))
	if resp.StatusCode != http.StatusServiceUnavailable || resp.Header.Get("Retry-After") == "" ||
		resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("%d %v", resp.StatusCode, resp.Header)
	}
	for _, want := range []string{"Planned update in progress", "Payroll &lt;b&gt;", route.Planned.Until.UTC().Format("15:04") + " UTC",
		`href="https://status.example.org/@/acme/payroll/"`, `http-equiv="refresh"`} {
		if !strings.Contains(body, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	if strings.Contains(body, "<script") || !strings.Contains(resp.Header.Get("Content-Security-Policy"), "default-src 'none'") {
		t.Error("the page must run nothing on the app's origin")
	}
}

func TestAnAPICallerDuringPlannedWorkGetsACode(t *testing.T) {
	route := plannedRoute(deadUpstream(t), time.Now().Add(20*time.Minute))
	tc, br := terminatedClient(t, newTestHandler(t, nil), route)
	req := mustRequest(t, http.MethodGet, "application/json")
	req.Header.Set("Origin", "https://chat.privasys.org")
	resp, body := roundTrip(t, tc, br, req)
	if resp.StatusCode != http.StatusServiceUnavailable || !strings.Contains(body, `"error":"planned_update"`) ||
		resp.Header.Get("Access-Control-Allow-Origin") != "https://chat.privasys.org" {
		t.Fatalf("%d %v %s", resp.StatusCode, resp.Header, body)
	}
}

func TestAnAppThatAnswersIsServedDuringPlannedWork(t *testing.T) {
	upstream, hits := upstreamCounter(t)
	tc, br := terminatedClient(t, newTestHandler(t, nil), plannedRoute(upstream.Listener.Addr().String(), time.Now().Add(time.Hour)))
	resp, body := roundTrip(t, tc, br, mustRequest(t, http.MethodGet, htmlAccept))
	if resp.StatusCode != http.StatusOK || body != "from enclave" || hits.Load() != 1 {
		t.Fatalf("%d %q", resp.StatusCode, body)
	}
}

func TestWorkThatEndedLeavesTheOrdinaryError(t *testing.T) {
	tc, br := terminatedClient(t, newTestHandler(t, nil), plannedRoute(deadUpstream(t), time.Now().Add(-time.Second)))
	resp, body := roundTrip(t, tc, br, mustRequest(t, http.MethodGet, htmlAccept))
	if resp.StatusCode != http.StatusBadGateway || strings.Contains(body, "Planned") {
		t.Fatalf("%d %q", resp.StatusCode, body)
	}
}

func TestAHostThatIsUpWhileItsAppIsNot(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Set-Cookie", "a=b")
		http.Error(w, "upstream unavailable", http.StatusBadGateway)
	}))
	defer srv.Close()
	route := plannedRoute(srv.Listener.Addr().String(), time.Now().Add(time.Hour))
	tc, br := terminatedClient(t, newTestHandler(t, nil), route)
	resp, body := roundTrip(t, tc, br, mustRequest(t, http.MethodGet, htmlAccept))
	if resp.StatusCode != http.StatusServiceUnavailable || !strings.Contains(body, "Planned update") || resp.Header.Get("Set-Cookie") != "" {
		t.Fatalf("navigation: %d %v", resp.StatusCode, resp.Header)
	}
	// The app's own clients keep the answer they know.
	resp, body = roundTrip(t, tc, br, mustRequest(t, http.MethodPost, "application/json"))
	if resp.StatusCode != http.StatusBadGateway || !strings.Contains(body, "upstream unavailable") {
		t.Fatalf("api: %d %q", resp.StatusCode, body)
	}
}

func TestWorkAnnouncedAfterTheConnectionOpened(t *testing.T) {
	live := plannedRoute(deadUpstream(t), time.Now().Add(time.Hour))
	opened := live
	opened.Planned = nil
	tc, br := terminatedClient(t, newTestHandler(t, func(string) (routetable.Route, bool) { return live, true }), opened)
	if resp, _ := roundTrip(t, tc, br, mustRequest(t, http.MethodGet, htmlAccept)); resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("status %d", resp.StatusCode)
	}
}
