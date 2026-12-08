package sync

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Privasys/platform-gateway/internal/routetable"
)

// TestFetchCarriesState checks that the syncer carries the optional route
// state from the feed into the table, and that dropping it releases the
// route.
func TestFetchCarriesState(t *testing.T) {
	var feed atomic.Value
	feed.Store(`{"version": "v1", "routes": [
		{"sni": "a.apps.privasys.org", "upstream": "10.0.0.1:443", "state": "quarantined"},
		{"sni": "b.apps.privasys.org", "upstream": "10.0.0.2:443"}
	]}`)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(feed.Load().(string)))
	}))
	defer srv.Close()

	table := routetable.New()
	s := New(table, srv.URL, "", time.Second)
	s.fetchOnce(context.Background())

	if r, ok := table.Lookup("a.apps.privasys.org"); !ok || !r.Quarantined() {
		t.Fatalf("a: route = %+v ok=%v, want quarantined", r, ok)
	}
	if r, ok := table.Lookup("b.apps.privasys.org"); !ok || r.Quarantined() {
		t.Fatalf("b: route = %+v ok=%v, want active", r, ok)
	}

	var released RoutesResponse
	released.Version = "v2"
	released.Routes = []routetable.Route{
		{SNI: "a.apps.privasys.org", Upstream: "10.0.0.1:443"},
		{SNI: "b.apps.privasys.org", Upstream: "10.0.0.2:443"},
	}
	b, _ := json.Marshal(released)
	feed.Store(string(b))
	s.fetchOnce(context.Background())

	if r, ok := table.Lookup("a.apps.privasys.org"); !ok || r.Quarantined() {
		t.Fatalf("a after release: route = %+v ok=%v, want active", r, ok)
	}
	if s.LastError() != nil {
		t.Fatalf("sync error: %v", s.LastError())
	}
}

// An answer with no routes is not applied over a table that has some, unless
// the control plane says the table is meant to be empty: one wrong answer must
// not withdraw every app and close every connection.
func TestEmptyAnswerDoesNotEmptyTheTable(t *testing.T) {
	var feed atomic.Value
	feed.Store(`{"version": "v1", "routes": [{"sni": "a.apps.privasys.org", "upstream": "10.0.0.1:443"}]}`)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(feed.Load().(string)))
	}))
	defer srv.Close()

	table := routetable.New()
	retired := 0
	table.OnRetired(func(routetable.Route) { retired++ })
	s := New(table, srv.URL, "", time.Second)
	s.fetchOnce(context.Background())
	if table.Count() != 1 || s.LastError() != nil {
		t.Fatalf("first sync: %d routes, %v", table.Count(), s.LastError())
	}

	for name, answer := range map[string]string{
		"no routes":       `{"version": "v2", "routes": []}`,
		"null routes":     `{"version": "v3", "routes": null}`,
		"no routes field": `{"version": "v4"}`,
		"empty object":    `{}`,
		"empty is false":  `{"version": "v5", "routes": [], "empty": false}`,
	} {
		feed.Store(answer)
		s.fetchOnce(context.Background())
		if _, ok := table.Lookup("a.apps.privasys.org"); !ok || table.Count() != 1 {
			t.Fatalf("%s: the table was emptied", name)
		}
		if s.LastError() == nil || !strings.Contains(s.LastError().Error(), "no routes") {
			t.Fatalf("%s: last error = %v", name, s.LastError())
		}
		if retired != 0 {
			t.Fatalf("%s: %d routes were retired", name, retired)
		}
	}

	// A good answer after the refused ones is applied, and clears the error.
	feed.Store(`{"version": "v6", "routes": [{"sni": "a.apps.privasys.org", "upstream": "10.0.0.1:443"}, {"sni": "b.apps.privasys.org", "upstream": "10.0.0.2:443"}]}`)
	s.fetchOnce(context.Background())
	if table.Count() != 2 || s.LastError() != nil {
		t.Fatalf("after a good answer: %d routes, %v", table.Count(), s.LastError())
	}

	// The control plane says the table is meant to be empty: applied. With no
	// grace period here, the two routes are retired at once.
	table.SetRemovalGrace(0)
	feed.Store(`{"version": "v7", "routes": [], "empty": true}`)
	s.fetchOnce(context.Background())
	if table.Count() != 0 || s.LastError() != nil || retired != 2 {
		t.Fatalf("explicitly empty: %d routes, %v, %d retired", table.Count(), s.LastError(), retired)
	}

	// An empty table takes an answer with no routes as it is.
	feed.Store(`{"version": "v8", "routes": []}`)
	s.fetchOnce(context.Background())
	if s.LastError() != nil {
		t.Fatalf("no routes over an empty table: %v", s.LastError())
	}
}
