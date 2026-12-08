package sni

import (
	"crypto/tls"
	"errors"
	"net"
	"testing"
	"time"
)

// helloWith returns the ClientHello a Go client sends for the given curve
// preferences (nil: the defaults), read whole from a pipe.
func helloWith(t *testing.T, serverName string, curves []tls.CurveID) []byte {
	t.Helper()
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	go func() {
		c := tls.Client(client, &tls.Config{
			ServerName:         serverName,
			InsecureSkipVerify: true,
			MinVersion:         tls.VersionTLS13,
			CurvePreferences:   curves,
			NextProtos:         []string{"h2", "http/1.1"},
		})
		c.SetDeadline(time.Now().Add(2 * time.Second))
		_ = c.Handshake() // fails: nothing answers
	}()
	server.SetReadDeadline(time.Now().Add(2 * time.Second))
	var hello []byte
	buf := make([]byte, 512)
	for {
		n, err := server.Read(buf)
		hello = append(hello, buf[:n]...)
		if _, _, perr := ParseClientHello(hello); !errors.Is(perr, ErrTruncated) {
			return hello
		}
		if err != nil {
			t.Fatalf("reading the ClientHello: %v (have %d bytes)", err, len(hello))
		}
	}
}

// keyShareGroups lists the groups a ClientHello carries a key share for.
func keyShareGroups(t *testing.T, hello []byte) []tls.CurveID {
	t.Helper()
	d := hello[5+4:]                          // record and handshake headers
	pos := 34                                 // version, random
	pos += 1 + int(d[pos])                    // session id
	pos += 2 + int(d[pos])<<8 + int(d[pos+1]) // cipher suites
	pos += 1 + int(d[pos])                    // compression methods
	end := pos + 2 + int(d[pos])<<8 + int(d[pos+1])
	pos += 2
	var groups []tls.CurveID
	for pos+4 <= end {
		typ := int(d[pos])<<8 | int(d[pos+1])
		l := int(d[pos+2])<<8 | int(d[pos+3])
		body := d[pos+4 : pos+4+l]
		pos += 4 + l
		if typ != 51 { // key_share
			continue
		}
		for p := 2; p+4 <= len(body); {
			groups = append(groups, tls.CurveID(int(body[p])<<8|int(body[p+1])))
			p += 4 + int(body[p+2])<<8 + int(body[p+3])
		}
	}
	return groups
}

// A ClientHello that offers a post-quantum hybrid key share is several times
// the size of a classical one: about 1.2 KB more for X25519MLKEM768, about
// 1.7 KB more for SecP384r1MLKEM1024. The gateway must still read the host
// name and the protocol list from it, however the bytes arrive.
func TestParseHybridClientHello(t *testing.T) {
	const host = "very-long-app-name-123.apps.privasys.org"
	classical := helloWith(t, host, []tls.CurveID{tls.X25519})

	for _, tc := range []struct {
		name   string
		curves []tls.CurveID
		share  tls.CurveID
		extra  int // least growth over the classical hello, in bytes
	}{
		{"Go defaults", nil, tls.X25519MLKEM768, 1184},
		{"X25519MLKEM768", []tls.CurveID{tls.X25519MLKEM768}, tls.X25519MLKEM768, 1184},
		{"SecP384r1MLKEM1024", []tls.CurveID{tls.SecP384r1MLKEM1024}, tls.SecP384r1MLKEM1024, 1568},
		{"SecP256r1MLKEM768", []tls.CurveID{tls.SecP256r1MLKEM768}, tls.SecP256r1MLKEM768, 1184},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hello := helloWith(t, host, tc.curves)

			// The hello really carries the hybrid share: the test would prove
			// nothing on a client that stopped offering it.
			found := false
			for _, g := range keyShareGroups(t, hello) {
				found = found || g == tc.share
			}
			if !found {
				t.Fatalf("no key share for %v in the hello (shares: %v)", tc.share, keyShareGroups(t, hello))
			}
			if len(hello) < len(classical)+tc.extra {
				t.Fatalf("hello is %d bytes, classical %d: expected at least %d more", len(hello), len(classical), tc.extra)
			}
			t.Logf("%d bytes (classical %d)", len(hello), len(classical))

			got, alpns, err := ParseClientHello(hello)
			if err != nil || got != host {
				t.Fatalf("ParseClientHello = %q, %v", got, err)
			}
			if !HasALPN(alpns, "h2") || !HasALPN(alpns, "http/1.1") {
				t.Fatalf("protocols = %v", alpns)
			}

			// Whatever part has arrived so far, the answer is "not all here
			// yet", never an error that would close the connection: a hello
			// this size crosses several TCP segments.
			for n := 0; n < len(hello); n++ {
				if _, _, err := ParseClientHello(hello[:n]); !errors.Is(err, ErrTruncated) {
					t.Fatalf("with %d of %d bytes: %v, want ErrTruncated", n, len(hello), err)
				}
			}
		})
	}
}
