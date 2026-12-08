package certloader

import (
	"crypto/tls"
	"testing"
)

// The public terminate listener accepts TLS 1.3 only.
func TestTLSConfigIsTLS13Only(t *testing.T) {
	if got := (&Loader{}).TLSConfig().MinVersion; got != tls.VersionTLS13 {
		t.Fatalf("MinVersion = %#x, want TLS 1.3", got)
	}
}
