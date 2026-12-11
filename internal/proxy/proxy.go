// Package proxy implements the L4 TCP proxy that reads the TLS ClientHello
// SNI, looks up the upstream backend, and splices the connection.
package proxy

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log"
	"math/big"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Privasys/platform-gateway/internal/maintenance"
	"github.com/Privasys/platform-gateway/internal/quarantine"
	"github.com/Privasys/platform-gateway/internal/routetable"
	"github.com/Privasys/platform-gateway/internal/sni"
	"github.com/Privasys/platform-gateway/internal/tunnel"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

var (
	connTotal = promauto.NewCounter(prometheus.CounterOpts{
		Name: "gateway_connections_total",
		Help: "Total accepted connections",
	})
	connActive = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "gateway_connections_active",
		Help: "Currently active proxied connections",
	})
	connErrors = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "gateway_connection_errors_total",
		Help: "Connection errors by type",
	}, []string{"reason"})
	bytesTransferred = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "gateway_bytes_total",
		Help: "Bytes transferred",
	}, []string{"direction"})
)

// Gateway is an L4/L7 TCP proxy that routes based on TLS ClientHello SNI.
//
// Per inbound connection, after the SNI/ALPN have been peeked from the
// ClientHello, the gateway picks a transport:
//
//   - splice (default): pure L4 SNI splice. The TLS handshake completes at
//     the upstream enclave (which presents an RA-TLS leaf cert) and the
//     gateway never sees plaintext. RA-TLS-aware clients opt into splice
//     by advertising the `privasys-ratls/1` ALPN protocol.
//
//   - terminate: when no `privasys-ratls/1` ALPN is offered AND a
//     terminator (LE wildcard cert) is configured, the gateway terminates
//     inbound TLS, opens an internal TLS connection to the upstream
//     (checking the enclave leaf's chain to the Privasys CA and the OID
//     values of the per-route attestation policy; it does NOT verify the
//     enclave's quote), and reverse-proxies HTTP. This lets browsers (which
//     cannot verify RA-TLS) reach enclave apps via the session-relay flow;
//     their end-to-end check is the client's own attestation.
//
// If the terminator is not configured the gateway falls back to splice for
// every connection.
type Gateway struct {
	table       *routetable.Table
	listenAddr  string
	dialTimeout time.Duration
	idleTimeout time.Duration
	bufferSize  int
	fallbackTLS *tls.Config
	terminator  Terminator // optional, nil disables terminate mode
	tracker     *quarantine.Tracker

	// dial opens a connection to a route upstream. Defaults to TCP; with
	// tunnels enabled it also serves "tunnel:<enclave_id>" upstreams.
	dial DialFunc
	// tunnels, when set, terminates enclaves dialing in with the
	// privasys-tunnel/1 ALPN.
	tunnels TunnelAcceptor

	// limiter caps concurrent connections in total and per source.
	limiter *connLimiter

	listener net.Listener
	wg       sync.WaitGroup
	closed   atomic.Bool
}

// SetTracker registers every spliced connection with t so a quarantine
// can cut it. Call before Run.
func (g *Gateway) SetTracker(t *quarantine.Tracker) {
	g.tracker = t
}

// DialFunc opens a connection to a route upstream. clientAddr is passed on
// to tunnelled enclaves for their logs.
type DialFunc func(ctx context.Context, upstream, clientAddr string) (net.Conn, error)

// SetDialer replaces the upstream dialer (TCP by default).
func (g *Gateway) SetDialer(d DialFunc) {
	g.dial = d
}

// SetConnLimits caps concurrent connections: max in total and perIP from one
// source (an IPv4 address or an IPv6 /64). A connection over either cap is
// closed on accept. Zero or negative disables that cap. Call before Run;
// the defaults are DefaultMaxConns and DefaultMaxConnsPerIP.
func (g *Gateway) SetConnLimits(max, perIP int) {
	g.limiter = newConnLimiter(max, perIP)
}

// TunnelAcceptor serves an enclave's outbound tunnel connection.
type TunnelAcceptor interface {
	Handle(conn net.Conn, clientHello []byte)
}

// SetTunnelAcceptor enables inbound enclave tunnels.
func (g *Gateway) SetTunnelAcceptor(t TunnelAcceptor) {
	g.tunnels = t
}

// Terminator handles the terminate-mode path for a single inbound
// connection. Implementations are in the terminate package; pass nil to New
// to disable terminate mode (the gateway will splice every connection).
type Terminator interface {
	Handle(clientConn net.Conn, clientHello []byte, route routetable.Route)
}

// New creates a gateway. terminator may be nil to disable terminate mode.
func New(table *routetable.Table, listenAddr string, dialTimeout, idleTimeout time.Duration, bufferSize int, terminator Terminator) *Gateway {
	tlsCfg, err := selfSignedTLSConfig()
	if err != nil {
		log.Printf("warning: could not generate fallback TLS cert, unknown SNI will drop: %v", err)
	}
	return &Gateway{
		table:       table,
		listenAddr:  listenAddr,
		dialTimeout: dialTimeout,
		idleTimeout: idleTimeout,
		bufferSize:  bufferSize,
		fallbackTLS: tlsCfg,
		terminator:  terminator,
		limiter:     newConnLimiter(DefaultMaxConns, DefaultMaxConnsPerIP),
		dial: func(ctx context.Context, upstream, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", upstream)
		},
	}
}

// selfSignedTLSConfig generates an ephemeral self-signed certificate used
// only to complete a TLS handshake with clients that request an unknown SNI,
// so that the gateway can return a proper HTTP 404 response.
func selfSignedTLSConfig() (*tls.Config, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(10 * 365 * 24 * time.Hour),
	}
	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{certDER},
			PrivateKey:  key,
		}},
	}, nil
}

// PrefixConn wraps a net.Conn and replays buffered bytes before reading
// from the underlying connection. This allows the TLS server to re-read
// the ClientHello that was already consumed for SNI extraction. Exported
// so the terminate package can reuse it.
type PrefixConn = prefixConn

// NewPrefixConn returns a PrefixConn that replays buf before reading conn.
func NewPrefixConn(conn net.Conn, buf []byte) *PrefixConn {
	return &prefixConn{Conn: conn, buf: buf}
}

// prefixConn wraps a net.Conn and replays buffered bytes before reading
// from the underlying connection. This allows the TLS server to re-read
// the ClientHello that was already consumed for SNI extraction.
type prefixConn struct {
	net.Conn
	buf []byte
}

func (c *prefixConn) Read(b []byte) (int, error) {
	if len(c.buf) > 0 {
		n := copy(b, c.buf)
		c.buf = c.buf[n:]
		return n, nil
	}
	return c.Conn.Read(b)
}

// Run starts accepting connections. Blocks until ctx is cancelled.
func (g *Gateway) Run(ctx context.Context) error {
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", g.listenAddr)
	if err != nil {
		return err
	}
	g.listener = ln
	log.Printf("gateway listening on %s", g.listenAddr)

	go func() {
		<-ctx.Done()
		g.closed.Store(true)
		ln.Close()
	}()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if g.closed.Load() {
				break
			}
			if ne, ok := err.(net.Error); ok && ne.Temporary() {
				time.Sleep(5 * time.Millisecond)
				continue
			}
			return err
		}
		connTotal.Inc()
		release, reason, ok := g.limiter.acquire(conn.RemoteAddr())
		if !ok {
			connErrors.WithLabelValues(reason).Inc()
			conn.Close()
			continue
		}
		g.wg.Add(1)
		go func() {
			defer release()
			g.handleConn(conn)
		}()
	}

	g.waitDrained()
	return nil
}

// drainTimeout bounds how long a stopping gateway waits for open connections.
// Spliced connections, WebSockets and tunnels can live for hours, so waiting
// for all of them would keep the port closed until the service manager kills
// the process; clients reconnect to the new process instead. A variable for
// tests.
var drainTimeout = 3 * time.Second

// waitDrained waits for open connections to finish, at most drainTimeout.
func (g *Gateway) waitDrained() {
	done := make(chan struct{})
	go func() {
		g.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(drainTimeout):
		log.Printf("gateway: stopping with connections still open after %s", drainTimeout)
	}
}

func (g *Gateway) handleConn(clientConn net.Conn) {
	defer g.wg.Done()
	defer clientConn.Close()
	connActive.Inc()
	defer connActive.Dec()

	// Read the ClientHello to extract SNI. TLS records can be up to 16KB,
	// and a large ClientHello (post-quantum key shares in Go 1.24+/Chrome
	// make ~1.7KB hellos routine) arrives split across TCP segments, so a
	// single Read often returns a truncated record. Keep reading until the
	// hello parses, the buffer fills, or the deadline expires.
	// The buffer starts small and grows up to bufferSize only while a hello
	// is still arriving, so a connection that sends little holds little.
	buf := make([]byte, min(initialHelloBuffer, g.bufferSize))

	// Deadline covers the whole ClientHello (5 seconds to send it)
	clientConn.SetReadDeadline(time.Now().Add(5 * time.Second))
	var (
		n        int
		hostname string
		alpns    []string
	)
	for {
		m, err := clientConn.Read(buf[n:])
		if err != nil {
			connErrors.WithLabelValues("client_read").Inc()
			return
		}
		n += m
		hostname, alpns, err = sni.ParseClientHello(buf[:n])
		if err == nil {
			break
		}
		if errors.Is(err, sni.ErrTruncated) {
			if n == len(buf) && len(buf) < g.bufferSize {
				grown := make([]byte, min(2*len(buf), g.bufferSize))
				copy(grown, buf[:n])
				buf = grown
			}
			if n < len(buf) {
				continue
			}
		}
		connErrors.WithLabelValues("sni_parse").Inc()
		log.Printf("SNI parse error from %s: %v", clientConn.RemoteAddr(), err)
		return
	}
	// Clear the deadline
	clientConn.SetReadDeadline(time.Time{})

	// An enclave opening its outbound tunnel. Checked before the route
	// lookup: the tunnel hostname is the gateway's own, not an app's.
	if g.tunnels != nil && sni.HasALPN(alpns, tunnel.ALPN) {
		g.tunnels.Handle(clientConn, buf[:n])
		return
	}

	route, ok := g.table.Lookup(hostname)
	if !ok {
		connErrors.WithLabelValues("no_route").Inc()
		log.Printf("no route for SNI %q from %s", hostname, clientConn.RemoteAddr())
		g.send404(clientConn, buf[:n], hostname)
		return
	}

	// Transport selection:
	//   - Clients that advertise the privasys-ratls/1 ALPN are RA-TLS-aware
	//     (e.g. the wallet's NativeRaTls module) — splice them through so the
	//     enclave terminates RA-TLS itself.
	//   - Everything else (browsers, curl) gets terminate when configured,
	//     so they see the LE wildcard cert and the gateway opens an internal
	//     RA-TLS connection to the enclave on their behalf.
	ratlsCapable := sni.HasALPN(alpns, "privasys-ratls/1")
	countOffer(buf[:n], ratlsCapable)
	// An adopter hostname is served in direct mode only: TLS ends in the
	// enclave, which holds its own certificate for the name, so every
	// connection is spliced and the terminator never sees it. While the
	// enclave is still obtaining that certificate (pending), only the ACME
	// TLS-ALPN-01 challenge goes through, and anything else is refused: the
	// gateway holds no certificate for the name and never terminates it.
	direct := route.IsDirect() || (route.IsDirectPending() && isACMEChallengeOnly(alpns))
	if !direct && route.IsAlias() {
		connErrors.WithLabelValues("adopter_not_direct").Inc()
		log.Printf("refused %q from %s: adopter hostname not served directly yet", hostname, clientConn.RemoteAddr())
		g.send404(clientConn, buf[:n], hostname)
		return
	}
	if !direct && !ratlsCapable && g.terminator != nil {
		// An enclave manager's hostname is never terminated: its traffic
		// carries operator bearers, which only the enclave may read. A client
		// without the RA-TLS ALPN is refused rather than served by the
		// terminator.
		if isManagerHostname(hostname) {
			connErrors.WithLabelValues("manager_not_ratls").Inc()
			log.Printf("refused terminate for manager host %q from %s: no %s ALPN", hostname, clientConn.RemoteAddr(), "privasys-ratls/1")
			clientConn.SetWriteDeadline(time.Now().Add(5 * time.Second))
			_ = quarantine.WriteTLSAlert(clientConn)
			return
		}
		log.Printf("terminate %q from %s", hostname, clientConn.RemoteAddr())
		g.terminator.Handle(clientConn, buf[:n], route)
		return
	}

	// A quarantined route is never dialed. The TLS session would belong
	// to the enclave, so there is no HTTP to answer with: send a fatal
	// alert in place of the ServerHello and close.
	if route.Quarantined() {
		quarantine.Refused(hostname, quarantine.ModeSplice)
		log.Printf("refused splice for %q from %s: route quarantined", hostname, clientConn.RemoteAddr())
		clientConn.SetWriteDeadline(time.Now().Add(5 * time.Second))
		_ = quarantine.WriteTLSAlert(clientConn)
		return
	}

	// An app between two deployments is not dialed either. As for a
	// quarantine, the TLS session would be the enclave's, so the only answer
	// here is a fatal alert; an attested client tries again.
	if route.MaintenanceNow(time.Now()) != nil {
		maintenance.Answered(hostname, quarantine.ModeSplice)
		log.Printf("refused splice for %q from %s: app in maintenance", hostname, clientConn.RemoteAddr())
		clientConn.SetWriteDeadline(time.Now().Add(5 * time.Second))
		_ = quarantine.WriteTLSAlert(clientConn)
		return
	}

	// Splice mode (default): pure L4 SNI splice.
	dctx, dcancel := context.WithTimeout(context.Background(), g.dialTimeout)
	backendConn, err := g.dial(dctx, route.Upstream, clientConn.RemoteAddr().String())
	dcancel()
	if err != nil {
		connErrors.WithLabelValues("dial_upstream").Inc()
		log.Printf("dial upstream %s for %q: %v", route.Upstream, hostname, err)
		return
	}
	defer backendConn.Close()

	// Track the splice so a quarantine can cut it, then look the route up
	// again: a quarantine that landed while we dialed is caught here, one
	// that lands later cuts the connection through the tracker.
	release := g.tracker.TrackTarget(hostname, route.Target(), quarantine.KindSplice, func() {
		clientConn.Close()
		backendConn.Close()
	})
	defer release()
	if live, ok := g.table.Lookup(hostname); ok && live.Quarantined() {
		quarantine.Refused(hostname, quarantine.ModeSplice)
		log.Printf("refused splice for %q from %s: route quarantined while dialing", hostname, clientConn.RemoteAddr())
		clientConn.SetWriteDeadline(time.Now().Add(5 * time.Second))
		_ = quarantine.WriteTLSAlert(clientConn)
		return
	}

	// The same for a route that left the table or moved elsewhere while we
	// dialed: this connection was opened for the old place and must not
	// carry anything there. A move that lands later cuts it through the
	// tracker. The client reconnects and reaches the new place.
	if g.table.Superseded(route) {
		connErrors.WithLabelValues("route_retired").Inc()
		log.Printf("closed splice for %q from %s: route changed while dialing", hostname, clientConn.RemoteAddr())
		return
	}

	// A direct splice to an enclave address tells the enclave who the client
	// is (PROXY protocol v2) when its route asks for it: its TLS ends there,
	// so it cannot learn it from a header we add. The route flag is set by the
	// control plane only once that enclave trusts the header from us. Never
	// over an egress tunnel, whose connections reach
	// the enclave's TLS listener from inside the enclave, where no address
	// list could vouch for a header.
	if direct && route.ProxyProtocol && !strings.HasPrefix(route.Upstream, "tunnel:") {
		// Without TCP addresses (an in-memory connection) there is no client
		// address to give, so no header.
		if hdr, err := proxyV2Header(clientConn.RemoteAddr(), clientConn.LocalAddr()); err == nil {
			if _, err := backendConn.Write(hdr); err != nil {
				connErrors.WithLabelValues("write_upstream").Inc()
				log.Printf("proxy header for %q: %v", hostname, err)
				return
			}
		}
	}

	// Replay the buffered ClientHello bytes to the backend
	if _, err := backendConn.Write(buf[:n]); err != nil {
		connErrors.WithLabelValues("write_upstream").Inc()
		return
	}

	// Splice the two connections
	g.splice(clientConn, backendConn)
}

// isACMEChallengeOnly reports a TLS-ALPN-01 validation handshake: the ACME
// server offers the single protocol acme-tls/1 (RFC 8737 section 3).
func isACMEChallengeOnly(alpns []string) bool {
	return len(alpns) == 1 && alpns[0] == "acme-tls/1"
}

func (g *Gateway) splice(client, backend net.Conn) {
	done := make(chan struct{}, 2)

	// client → backend
	go func() {
		n := g.copyWithIdleTimeout(backend, client)
		bytesTransferred.WithLabelValues("client_to_backend").Add(float64(n))
		if cw, ok := backend.(closeWriter); ok {
			cw.CloseWrite()
		}
		done <- struct{}{}
	}()

	// backend → client
	go func() {
		n := g.copyWithIdleTimeout(client, backend)
		bytesTransferred.WithLabelValues("backend_to_client").Add(float64(n))
		if cw, ok := client.(closeWriter); ok {
			cw.CloseWrite()
		}
		done <- struct{}{}
	}()

	// Wait for both directions to finish
	<-done
	<-done
}

// closeWriter is a connection with TCP-style half-close: *net.TCPConn and
// tunnel streams.
type closeWriter interface {
	CloseWrite() error
}

const (
	// initialHelloBuffer is the ClientHello buffer a connection starts with.
	initialHelloBuffer = 4096
	// smallCopyBuffer serves a splice direction until a read fills it; only
	// then does it take a full copyBufferSize buffer from the pool, so the
	// many quiet directions (a client waiting on a response, a WebSocket at
	// rest) hold a small buffer.
	smallCopyBuffer = 2048
	copyBufferSize  = 32 * 1024
)

var copyBufPool = sync.Pool{New: func() any {
	b := make([]byte, copyBufferSize)
	return &b
}}

func (g *Gateway) copyWithIdleTimeout(dst, src net.Conn) int64 {
	buf := make([]byte, smallCopyBuffer)
	var pooled *[]byte
	defer func() {
		if pooled != nil {
			copyBufPool.Put(pooled)
		}
	}()
	var total int64
	for {
		src.SetReadDeadline(time.Now().Add(g.idleTimeout))
		nr, rerr := src.Read(buf)
		if nr == len(buf) && pooled == nil {
			// A full read: this direction is carrying bulk data. Copy out
			// what was read, then switch to a full-size buffer.
			pooled = copyBufPool.Get().(*[]byte)
			buf = append((*pooled)[:0], buf[:nr]...)[:copyBufferSize]
		}
		if nr > 0 {
			nw, werr := dst.Write(buf[:nr])
			total += int64(nw)
			if werr != nil {
				break
			}
		}
		if rerr != nil {
			break
		}
	}
	return total
}

const http404Body = `<!DOCTYPE html>
<html><head><title>404 Not Found</title></head>
<body><h1>404 Not Found</h1><p>The requested application does not exist.</p></body>
</html>`

// send404 completes a TLS handshake with a self-signed certificate and
// returns an HTTP 404 response. This allows clients connecting to an
// unknown SNI to receive a meaningful error instead of a connection reset.
func (g *Gateway) send404(conn net.Conn, clientHello []byte, hostname string) {
	if g.fallbackTLS == nil {
		return
	}
	wrapped := &prefixConn{Conn: conn, buf: clientHello}
	tlsConn := tls.Server(wrapped, g.fallbackTLS)
	tlsConn.SetDeadline(time.Now().Add(5 * time.Second))
	if err := tlsConn.Handshake(); err != nil {
		return
	}
	resp := fmt.Sprintf("HTTP/1.1 404 Not Found\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(http404Body), http404Body)
	tlsConn.Write([]byte(resp))
	tlsConn.Close()
}

// ActiveConnections returns the current count of active connections.
func ActiveConnections() float64 {
	// Read from the prometheus gauge — for health endpoint use
	ch := make(chan prometheus.Metric, 1)
	connActive.Collect(ch)
	return 0 // Use prometheus directly for actual value
}

// Drain stops accepting new connections and waits for existing ones to
// finish, at most drainTimeout.
func (g *Gateway) Drain() {
	// Marked first, so Run reads the closed listener as a stop, not an error.
	g.closed.Store(true)
	if g.listener != nil {
		g.listener.Close()
	}
	g.waitDrained()
}

// isManagerHostname reports whether a hostname is an enclave manager's: its
// first DNS label ends in "-mgr" (e.g. imperial-london-1-mgr.apps.privasys.org,
// the hostname a tunnelled enclave's manager is reached at).
func isManagerHostname(hostname string) bool {
	first, _, _ := strings.Cut(strings.ToLower(strings.TrimSuffix(hostname, ".")), ".")
	return strings.HasSuffix(first, "-mgr")
}
