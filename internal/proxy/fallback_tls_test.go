package proxy

import (
	"crypto/tls"
	"testing"
)

// The answer for a name with no route is given over TLS 1.3 only, like every
// other listener of the gateway.
func TestNoRouteAnswerIsTLS13Only(t *testing.T) {
	cfg, err := selfSignedTLSConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MinVersion != tls.VersionTLS13 {
		t.Fatalf("the no-route answer accepts TLS below 1.3 (MinVersion %#x)", cfg.MinVersion)
	}
}
