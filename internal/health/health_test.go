package health

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Privasys/platform-gateway/internal/routetable"
	routesync "github.com/Privasys/platform-gateway/internal/sync"
)

// TestToken checks that with a token every path needs it, and that without
// one the paths answer as before.
func TestToken(t *testing.T) {
	table := routetable.New()
	syncer := routesync.New(table, "https://example.invalid", "", 0)
	get := func(h http.Handler, path, auth string) int {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}

	locked := New(table, syncer, "s3cret").Handler()
	for _, path := range []string{"/healthz", "/readyz", "/metrics"} {
		for _, auth := range []string{"", "Bearer wrong", "Bearer s3cret ", "bearer s3cret", "s3cret"} {
			if code := get(locked, path, auth); code != http.StatusUnauthorized {
				t.Errorf("%s with %q: %d, want 401", path, auth, code)
			}
		}
		if code := get(locked, path, "Bearer s3cret"); code == http.StatusUnauthorized {
			t.Errorf("%s with the token: 401", path)
		}
	}

	open := New(table, syncer, "").Handler()
	if code := get(open, "/healthz", ""); code != http.StatusOK {
		t.Errorf("/healthz without a token configured: %d, want 200", code)
	}
}
