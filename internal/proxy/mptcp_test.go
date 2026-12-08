package proxy

import (
	"net"
	"testing"
)

// TestListenersDoNotUseMultipathTCP keeps Multipath TCP off on the gateway's
// listeners. From a go line of 1.24, Go listeners accept MPTCP by default; the
// `godebug multipathtcp=0` line in go.mod turns that off again, because the
// gateway faces the internet directly, gains nothing from MPTCP, and should not
// expose that part of the kernel.
func TestListenersDoNotUseMultipathTCP(t *testing.T) {
	var lc net.ListenConfig
	if lc.MultipathTCP() {
		t.Fatal("the default listener uses Multipath TCP; go.mod must carry `godebug multipathtcp=0`")
	}
}
