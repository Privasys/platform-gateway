package sync

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Privasys/platform-gateway/internal/routetable"
)

// TestRouteWithANamedUpstreamIsRefused checks that a route whose upstream is a
// DNS name never enters the table, while the routes beside it do.
func TestRouteWithANamedUpstreamIsRefused(t *testing.T) {
	answer := RoutesResponse{Version: "v1", Routes: []routetable.Route{
		{SNI: "ip.test", Upstream: "10.0.0.1:443"},
		{SNI: "tunnel.test", Upstream: "tunnel:enc-1"},
		{SNI: "name.test", Upstream: "enclave.example:443"},
		{SNI: "bare.test", Upstream: "localhost:443"},
		{SNI: "empty.test", Upstream: ""},
	}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(answer)
	}))
	defer srv.Close()

	table := routetable.New()
	s := New(table, srv.URL, "", time.Hour)
	s.client = srv.Client()
	s.fetchOnce(context.Background())

	for host, want := range map[string]bool{
		"ip.test": true, "tunnel.test": true,
		"name.test": false, "bare.test": false, "empty.test": false,
	} {
		if _, ok := table.Lookup(host); ok != want {
			t.Errorf("route %s in the table: %v, want %v", host, ok, want)
		}
	}

	// An answer whose routes are all refused does not empty the table.
	answer = RoutesResponse{Version: "v2", Routes: []routetable.Route{{SNI: "name.test", Upstream: "enclave.example:443"}}}
	s.fetchOnce(context.Background())
	if _, ok := table.Lookup("ip.test"); !ok {
		t.Error("an answer holding only refused routes emptied the table")
	}
}
