package sni

import (
	"crypto/tls"
	"net"
	"testing"
	"time"
)

// clientHello returns the first flight a Go client sends with the given
// key-exchange groups.
func clientHello(t *testing.T, groups []tls.CurveID) []byte {
	t.Helper()
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	go func() {
		c := tls.Client(client, &tls.Config{ServerName: "app.example.org", CurvePreferences: groups, InsecureSkipVerify: true})
		_ = c.Handshake()
	}()
	buf := make([]byte, 16384)
	n := 0
	server.SetReadDeadline(time.Now().Add(5 * time.Second))
	for {
		m, err := server.Read(buf[n:])
		if err != nil {
			t.Fatalf("read the hello: %v", err)
		}
		n += m
		if _, _, err := ParseClientHello(buf[:n]); err == nil {
			return buf[:n]
		}
	}
}

func TestOffersGroup(t *testing.T) {
	hybrid := clientHello(t, []tls.CurveID{tls.X25519MLKEM768, tls.X25519})
	if !OffersGroup(hybrid, X25519MLKEM768) {
		t.Error("a hello that lists X25519MLKEM768 is read as not offering it")
	}
	classical := clientHello(t, []tls.CurveID{tls.X25519, tls.CurveP256})
	if OffersGroup(classical, X25519MLKEM768) {
		t.Error("a hello with classical groups only is read as offering X25519MLKEM768")
	}
	if !OffersGroup(classical, uint16(tls.X25519)) {
		t.Error("a hello that lists X25519 is read as not offering it")
	}
	if uint16(tls.X25519MLKEM768) != X25519MLKEM768 {
		t.Error("the group's number differs from crypto/tls")
	}
}

// Anything short or malformed counts as not offering, without a panic.
func TestOffersGroupMalformed(t *testing.T) {
	hello := clientHello(t, []tls.CurveID{tls.X25519MLKEM768})
	for i := 0; i < len(hello); i++ {
		OffersGroup(hello[:i], X25519MLKEM768)
	}
	for i := range hello {
		b := append([]byte(nil), hello...)
		b[i] ^= 0xff
		OffersGroup(b, X25519MLKEM768)
	}
	if OffersGroup(nil, X25519MLKEM768) {
		t.Error("an empty buffer is read as offering a group")
	}
}
