// Package terminate implements the gateway's TLS-termination path used
// by the session-relay flow. For routes whose Mode == "terminate":
//
//  1. The gateway terminates the public TLS handshake using a Let's
//     Encrypt wildcard certificate (loaded by certloader). This produces
//     a publicly-trusted cert path so browsers don't error on a
//     self-signed enclave RA-TLS leaf.
//  2. The gateway opens an internal RA-TLS connection to the upstream
//     enclave and verifies the deterministic-path leaf cert against the
//     route's attestation policy (a snapshot of expected RA-TLS OID
//     values originating from the management service).
//  3. HTTP requests are reverse-proxied across the internal leg. The
//     request body is opaque to the gateway: in the session-relay flow
//     the SDK seals the body with AES-256-GCM keyed by an ECDH-derived
//     session key the gateway never sees, so confidentiality remains
//     end-to-end SDK ↔ enclave even though the gateway terminates TLS.
//
// The gateway is therefore a routing convenience and a public-cert
// authority for browsers; it adds no new trust assumption beyond what
// it already carried in pure-splice mode (it sees the SNI on every
// connection either way).
package terminate

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/Privasys/platform-gateway/internal/maintenance"
	"github.com/Privasys/platform-gateway/internal/planned"
	"github.com/Privasys/platform-gateway/internal/quarantine"
	"github.com/Privasys/platform-gateway/internal/routetable"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

var (
	terminatedTotal = promauto.NewCounter(prometheus.CounterOpts{
		Name: "gateway_terminate_connections_total",
		Help: "TLS-terminated inbound connections",
	})
	terminateErrors = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "gateway_terminate_errors_total",
		Help: "Terminate-mode errors by reason",
	}, []string{"reason"})
	upstreamHandshakes = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "gateway_terminate_upstream_handshakes_total",
		Help: "Internal RA-TLS handshakes to enclaves by result",
	}, []string{"result"})
)

// acmeALPNProto is the protocol a TLS-ALPN-01 challenge negotiates
// (RFC 8737). Kept as a literal so this package does not depend on the ACME
// client; certmgr owns issuance.
const acmeALPNProto = "acme-tls/1"

const (
	// maxRequestHeaderBytes bounds one request's line and headers.
	maxRequestHeaderBytes = 1 << 20
	// requestHeaderTimeout bounds reading one request's line and headers
	// once its first byte has arrived (the idle timeout covers the wait
	// for that byte).
	requestHeaderTimeout = 30 * time.Second
)

// PolicyDoc is the on-the-wire shape of attestation_policy.
type PolicyDoc struct {
	ExpectedOIDs map[string]string `json:"expected_oids,omitempty"`
}

// Handler implements proxy.Terminator.
type Handler struct {
	tlsConfig    *tls.Config
	dialTimeout  time.Duration
	idleTimeout  time.Duration
	caCertPool   *x509.CertPool
	insecureSkip bool
	// Exact-match allow-list (e.g. https://chat.privasys.org).
	corsOrigins map[string]struct{}
	// Wildcard suffix allow-list. Each entry was configured as
	// "*.privasys.org" or "https://*.privasys.org"; we store the
	// host suffix WITHOUT the leading dot, e.g. "privasys.org". An
	// origin matches when its host equals the suffix or ends with
	// "." + suffix. Scheme is not constrained at the suffix level
	// (browsers only send Origin for http/https anyway).
	corsSuffixes []string
	// Domains whose subdomains are tenant apps (lower-case, no leading
	// dot); a wildcard suffix never reaches across one (underAppDomain).
	appDomains []string

	// One reverse proxy per upstream so connections are pooled. The
	// transport is reset whenever the route's policy changes.
	mu      sync.Mutex
	proxies map[string]*upstreamProxy

	// Multiplexed sealed-WebSocket pools (wsmux.go), one per upstream,
	// reset like proxies when the route's policy or SNI changes.
	muxMu    sync.Mutex
	muxPools map[string]*gwMuxPool

	// lookup reads the live route table so a quarantine reaches
	// keep-alive connections opened before it, not only new ones.
	lookup func(sni string) (routetable.Route, bool)
	// superseded says whether a connection opened for a route must stop
	// (routetable.Table.Superseded).
	superseded func(routetable.Route) bool

	// tracker holds the in-flight requests, tunnelled WebSockets and
	// sealed mux streams per host, so a quarantine can cut them.
	tracker *quarantine.Tracker

	// dial opens connections to route upstreams.
	dial DialFunc
}

// dialUpstream dials upstream within the handler's dial timeout.
func (h *Handler) dialUpstream(ctx context.Context, upstream string) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, h.dialTimeout)
	defer cancel()
	return h.dial(ctx, upstream, "")
}

type upstreamProxy struct {
	policyHash string
	rp         *httputil.ReverseProxy
	cancel     context.CancelFunc
}

// Options configures the handler.
type Options struct {
	TLSConfig    *tls.Config
	DialTimeout  time.Duration
	IdleTimeout  time.Duration
	CACertPool   *x509.CertPool // pool used to validate upstream RA-TLS certs (the enclave's intermediary CA chain)
	InsecureSkip bool           // dev/test only: skip RA-TLS chain validation, only enforce expected-OID policy
	CORSOrigins  []string       // allowed CORS origins; empty disables CORS injection (enclave is expected to handle it)
	// AppDomains are domains whose subdomains are tenant apps (for example
	// apps.privasys.org). A wildcard CORS entry never matches an origin
	// under one unless the entry itself is at or under that domain. Labels
	// "apps" and "apps-*" are recognised without configuration.
	AppDomains []string
	// Lookup, when set, is consulted before every request on a
	// terminated connection (typically routetable.Table.Lookup) so a
	// route quarantined after the connection was opened is refused
	// from its next request on. Nil checks the route at connect only.
	Lookup func(sni string) (routetable.Route, bool)
	// Superseded, when set, decides whether a connection opened for a route
	// must stop (typically routetable.Table.Superseded). Without it, a route
	// that differs from Lookup, or is absent from it, stops at once.
	Superseded func(routetable.Route) bool
	// Tracker, when set, registers open traffic per host so a route
	// turning quarantined cuts it. Nil tracks nothing.
	Tracker *quarantine.Tracker
	// Dial, when set, opens connections to route upstreams (for example
	// tunnel streams for "tunnel:<enclave_id>" upstreams). Nil dials TCP.
	Dial DialFunc
}

// DialFunc opens a connection to a route upstream. clientAddr is the
// connecting client's address, informational only.
type DialFunc func(ctx context.Context, upstream, clientAddr string) (net.Conn, error)

// New creates a Handler. tlsConfig must be set up by the caller (typically
// from a certloader.Loader's TLSConfig()).
func New(opts Options) *Handler {
	if opts.DialTimeout == 0 {
		// Keep this short. The dev/demo enclaves run on Spot VMs that
		// are routinely stopped; when they are off the upstream IP
		// drops SYNs (no RST) and we'd otherwise wait the full
		// timeout before returning 502 to the browser — leaving the
		// user staring at a spinner for ~7 s on every prompt. A 2 s
		// cap is plenty for any healthy enclave we'd accept traffic
		// for: the upstream lives in the same region, and the
		// per-route reverse proxy keeps idle connections pooled so
		// the dial only happens on the very first request.
		opts.DialTimeout = 2 * time.Second
	}
	if opts.IdleTimeout == 0 {
		opts.IdleTimeout = 300 * time.Second
	}
	if opts.Dial == nil {
		opts.Dial = func(ctx context.Context, upstream, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", upstream)
		}
	}
	origins := make(map[string]struct{}, len(opts.CORSOrigins))
	var suffixes []string
	for _, o := range opts.CORSOrigins {
		o = strings.TrimSpace(o)
		if o == "" {
			continue
		}
		if suf, ok := parseWildcardOrigin(o); ok {
			suffixes = append(suffixes, suf)
			continue
		}
		origins[o] = struct{}{}
	}
	var appDomains []string
	for _, d := range opts.AppDomains {
		d = strings.ToLower(strings.Trim(strings.TrimSpace(d), "."))
		d = strings.TrimPrefix(d, "*.")
		if d != "" {
			appDomains = append(appDomains, d)
		}
	}
	return &Handler{
		appDomains:   appDomains,
		tlsConfig:    opts.TLSConfig,
		dialTimeout:  opts.DialTimeout,
		idleTimeout:  opts.IdleTimeout,
		caCertPool:   opts.CACertPool,
		insecureSkip: opts.InsecureSkip,
		corsOrigins:  origins,
		corsSuffixes: suffixes,
		proxies:      make(map[string]*upstreamProxy),
		muxPools:     make(map[string]*gwMuxPool),
		lookup:       opts.Lookup,
		superseded:   opts.Superseded,
		tracker:      opts.Tracker,
		dial:         opts.Dial,
	}
}

// Forget drops everything cached for a route the table retired: its reverse
// proxy with its pooled connections, and its mux pool with every browser
// socket riding it. Without this an app that is stopped, or an enclave that
// moves address, leaves its entries behind for the life of the process,
// since proxyFor and muxPoolFor only ever replace an entry of the same app.
// Wire it to routetable.Table.OnRetired.
func (h *Handler) Forget(route routetable.Route) {
	proxyPrefix := route.Upstream + "|" + route.UpstreamName() + "|"
	h.mu.Lock()
	for k, p := range h.proxies {
		if strings.HasPrefix(k, proxyPrefix) {
			if p.cancel != nil {
				p.cancel()
			}
			if tr, ok := p.rp.Transport.(interface{ CloseIdleConnections() }); ok {
				tr.CloseIdleConnections()
			}
			delete(h.proxies, k)
		}
	}
	h.mu.Unlock()

	muxPrefix := route.Upstream + "|" + route.SNI + "|"
	h.muxMu.Lock()
	for k, p := range h.muxPools {
		if strings.HasPrefix(k, muxPrefix) {
			p.closeAll()
			delete(h.muxPools, k)
		}
	}
	h.muxMu.Unlock()
}

// Handle implements proxy.Terminator. clientHello is the buffered bytes
// already consumed from clientConn during SNI extraction; they are replayed
// into the TLS server before the handshake.
func (h *Handler) Handle(clientConn net.Conn, clientHello []byte, route routetable.Route) {
	terminatedTotal.Inc()
	defer clientConn.Close()

	// Replay the ClientHello so the TLS server sees the original handshake.
	wrapped := newPrefixConn(clientConn, clientHello)
	tlsConn := tls.Server(wrapped, h.tlsConfig)
	tlsConn.SetDeadline(time.Now().Add(10 * time.Second))
	if err := tlsConn.Handshake(); err != nil {
		terminateErrors.WithLabelValues("tls_handshake").Inc()
		log.Printf("terminate: TLS handshake from %s for %q failed: %v", clientConn.RemoteAddr(), route.SNI, err)
		return
	}
	tlsConn.SetDeadline(time.Time{})

	// A TLS-ALPN-01 challenge is a handshake and nothing more: the CA closes
	// the connection without sending a request. Reading one would log a
	// malformed request for every certificate we obtain.
	if tlsConn.ConnectionState().NegotiatedProtocol == acmeALPNProto {
		return
	}

	// A quarantined route never reaches the upstream: skip the proxy
	// setup and let the request loop answer every request with a 503.
	if route.Quarantined() {
		h.serveHTTP(tlsConn, route, nil)
		return
	}

	rp, err := h.proxyFor(route)
	if err != nil {
		terminateErrors.WithLabelValues("upstream_setup").Inc()
		log.Printf("terminate: upstream setup for %q (%s): %v", route.SNI, route.Upstream, err)
		writeStatus(tlsConn, 502, "upstream RA-TLS setup failed")
		return
	}

	h.serveHTTP(tlsConn, route, rp)
}

// serveHTTP reads HTTP/1.1 requests off the terminated TLS conn and forwards
// each through the reverse proxy until the client hangs up.
func (h *Handler) serveHTTP(tlsConn *tls.Conn, route routetable.Route, rp *httputil.ReverseProxy) {
	lr := &headerLimitReader{r: tlsConn}
	br := bufio.NewReader(lr)
	for {
		// Wait up to the idle timeout for the next request to start, then
		// give its line and headers a bounded time and size.
		lr.limit(maxRequestHeaderBytes)
		tlsConn.SetReadDeadline(time.Now().Add(h.idleTimeout))
		if _, err := br.Peek(1); err != nil {
			if err != io.EOF && !isClosedConn(err) {
				log.Printf("terminate: read request from client for %q: %v", route.SNI, err)
			}
			return
		}
		tlsConn.SetReadDeadline(time.Now().Add(requestHeaderTimeout))
		req, err := http.ReadRequest(br)
		lr.unlimit()
		if err != nil {
			if err != io.EOF && !isClosedConn(err) {
				log.Printf("terminate: read request from client for %q: %v", route.SNI, err)
			}
			if errors.Is(err, errHeaderTooLarge) {
				writeStatus(tlsConn, http.StatusRequestHeaderFieldsTooLarge, "request headers too large")
			}
			return
		}
		tlsConn.SetReadDeadline(time.Time{})

		// CORS preflight short-circuit. Browsers issue OPTIONS with
		// Origin + Access-Control-Request-* headers before any
		// non-simple cross-origin request; the enclave never sees them
		// (gateway terminates), and most enclave servers don't speak
		// CORS anyway. We answer here when the origin is allowed.
		if req.Method == http.MethodOptions && h.isAllowedOrigin(req.Header.Get("Origin")) {
			writeCORSPreflight(tlsConn, req)
			continue
		}

		// App between two deployments: the gateway answers itself, sealed
		// WebSocket upgrades included, and opens nothing to the enclave, so
		// the route's attestation policy is never tried against an enclave
		// that is half deployed. The connection is closed after the answer;
		// the page reloads on a new one.
		if m := h.maintenance(route); m != nil {
			maintenance.Answered(route.SNI, quarantine.ModeTerminate)
			w := newConnResponseWriter(tlsConn, br)
			w.head = req.Method == http.MethodHead
			w.Header().Set("Connection", "close")
			maintenance.Write(w, req, m, h.corsRefusalHeaders(req))
			w.flushClose(req)
			return
		}

		// Quarantined route: refuse every request, sealed WebSocket
		// upgrades included, without touching the upstream. The CORS
		// headers let a cross-origin SDK read the reason.
		if rp == nil || h.quarantined(route) {
			h.refuseQuarantined(tlsConn, req, route)
			return
		}

		// Sealed WebSocket: terminate the browser socket here and relay it
		// as a stream over the shared enclave mux leg, so the enclave holds
		// a few pooled connections instead of one per client.
		if p := parseSealedWS(req); p != nil {
			h.serveSealedWSMux(newConnResponseWriter(tlsConn, br), req, route, p)
			return
		}

		// Track the request while it runs, so a quarantine cuts a
		// streamed response or a tunnelled WebSocket instead of letting
		// it keep reaching the enclave, then check again: a quarantine
		// that landed after the check above is caught here.
		kind := quarantine.KindHTTP
		if strings.EqualFold(req.Header.Get("Upgrade"), "websocket") {
			kind = quarantine.KindWebSocket
		}
		// Cancelling the request context tears down the enclave leg too
		// (the proxied request, or the tunnel of an upgraded WebSocket).
		ctx, cancelReq := context.WithCancel(req.Context())
		req = req.WithContext(ctx)
		release := h.tracker.TrackTarget(route.SNI, route.Target(), kind, func() {
			cancelReq()
			tlsConn.NetConn().Close()
		})
		if h.quarantined(route) {
			release()
			cancelReq()
			h.refuseQuarantined(tlsConn, req, route)
			return
		}

		// The route left the table or moved elsewhere since this connection
		// was accepted: the request must not go to the old place. Close the
		// connection; the client reconnects and is routed afresh. A move that
		// lands while the request runs cuts it through the tracker.
		if h.retired(route) {
			release()
			cancelReq()
			log.Printf("terminate: closed connection for %q: route changed", route.SNI)
			return
		}

		// Set the host header so the upstream sees the public hostname.
		req.URL.Host = route.Upstream
		req.URL.Scheme = "https"
		req.RequestURI = ""
		if req.Host == "" {
			req.Host = route.SNI
		}

		// We want to write the response back over the same TLS conn.
		w := newConnResponseWriter(tlsConn, br)
		w.head = req.Method == http.MethodHead
		// Inject CORS response headers for allowed origins so the
		// browser accepts the cross-origin response. The proxy strips
		// hop-by-hop headers; CORS headers are end-to-end and safe to
		// add at this layer.
		if origin := req.Header.Get("Origin"); origin != "" && h.isAllowedOrigin(origin) {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Vary", "Origin")
			w.Header().Set("Access-Control-Allow-Credentials", "true")
			// Expose the enclave's session-relay diagnostics headers to
			// the browser SDK: without this, cross-origin JS cannot read
			// any X-Privasys-* response header (the SDK primarily
			// branches on response-body fields, but the inner status of
			// sealed streams and the EncAuth reject reason are also
			// carried here).
			w.Header().Set("Access-Control-Expose-Headers",
				"X-Privasys-Reason, X-Privasys-EncAuth-Reject, X-Privasys-Inner-Status, X-Privasys-Edge")
		}
		w.keepOwnHeaders()
		rp.ServeHTTP(w, req)
		release()
		cancelReq()

		// A WebSocket upgrade hijacks the conn: the reverse proxy now owns it
		// (it wrote the 101 and is pumping bytes between the client and the
		// enclave). Stop the request loop and do NOT flushClose — touching the
		// conn now would corrupt the tunnelled WebSocket.
		if w.hijacked {
			return
		}
		w.flushClose(req)

		// Honour Connection: close from either side.
		if strings.EqualFold(req.Header.Get("Connection"), "close") || w.closeRequested {
			return
		}
	}
}

// publicTransportHeader is the enclave runtime's marker on a response it
// served in the clear on a declared surface (static shell, public route).
// Such a response is anonymous by construction on the enclave side; here it
// means the runtime's CORS decision wins over the gateway's injection.
const publicTransportHeader = "X-Privasys-Transport"

func isPublicResponse(h http.Header) bool {
	return h.Get(publicTransportHeader) == "public"
}

// reconcilePublicCORS merges the gateway's per-origin CORS injection (set on
// the writer before the proxy ran) with the runtime's headers on a public
// response: an open "*" from the runtime replaces the origin echo, and a
// public response never allows credentials. Without the runtime's "*" the
// gateway's echo stays (a static asset fetched from an allowed origin).
func reconcilePublicCORS(h http.Header) {
	if !isPublicResponse(h) {
		return
	}
	h.Del("Access-Control-Allow-Credentials")
	open := false
	for _, v := range h.Values("Access-Control-Allow-Origin") {
		if strings.TrimSpace(v) == "*" {
			open = true
		}
	}
	if open {
		h.Set("Access-Control-Allow-Origin", "*")
		h.Del("Vary")
	}
	if vs := h.Values("Access-Control-Expose-Headers"); len(vs) > 1 {
		seen := map[string]bool{}
		merged := make([]string, 0, 8)
		for _, line := range vs {
			for _, tok := range strings.Split(line, ",") {
				t := strings.TrimSpace(tok)
				if t == "" || seen[strings.ToLower(t)] {
					continue
				}
				seen[strings.ToLower(t)] = true
				merged = append(merged, t)
			}
		}
		h.Set("Access-Control-Expose-Headers", strings.Join(merged, ", "))
	}
}

// proxyFor returns the cached reverse proxy for this upstream, or builds
// one on first use / when the policy or SNI changes.
//
// The SNI is part of the cache key because it gets baked into both the
// Director closure (req.Host rewrite for vhost routing) and the TLS
// client config ServerName. If two routes share the same upstream
// IP:port but differ in SNI (e.g. an app is re-deployed under a new
// hostname while reusing the same enclave VM), reusing a cached proxy
// keyed only on upstream would silently rewrite Host to the *old* SNI
// and the upstream would 404. See bug observed 2026-05-21 where
// `confidential-ai-demo` was deleted and re-deployed as
// `confidential-ai` on the same enclave; the gateway kept rewriting
// Host to `confidential-ai-demo.apps-test.privasys.org` for several
// minutes after the route table updated.
// On an alias route every upstream-facing name is the canonical app
// hostname, not the adopter's: route.UpstreamName() is used for the SNI we
// present, the Host we rewrite to, the attestation check and the cache key.
func (h *Handler) proxyFor(route routetable.Route) (*httputil.ReverseProxy, error) {
	policyHash := hashPolicy(route.AttestationPolicy)
	upstreamName := route.UpstreamName()
	app := route.Upstream + "|" + upstreamName + "|"
	key := app + policyHash

	h.mu.Lock()
	defer h.mu.Unlock()

	if existing, ok := h.proxies[key]; ok {
		return existing.rp, nil
	}
	// Drop this app's entry under its previous policy. Other apps on the
	// same (mutualised) upstream keep theirs and their pooled connections.
	for k, p := range h.proxies {
		if strings.HasPrefix(k, app) {
			if p.cancel != nil {
				p.cancel()
			}
			delete(h.proxies, k)
		}
	}

	policy, err := parsePolicy(route.AttestationPolicy)
	if err != nil {
		return nil, fmt.Errorf("parse policy: %w", err)
	}

	// A tunnel upstream ("tunnel:<id>") is not a host:port; the transport
	// dials route.Upstream itself, so the URL only needs a valid host.
	targetHost := route.Upstream
	if strings.HasPrefix(targetHost, "tunnel:") {
		targetHost = upstreamName
	}
	target, err := url.Parse("https://" + targetHost)
	if err != nil {
		return nil, fmt.Errorf("parse upstream URL: %w", err)
	}

	transport := &http.Transport{
		// Every connection of this transport goes to this route's
		// upstream, whatever address the URL resolves to.
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return h.dialUpstream(ctx, route.Upstream)
		},
		TLSClientConfig: &tls.Config{
			// We deliberately use InsecureSkipVerify and validate the RA-TLS
			// cert in VerifyPeerCertificate: the upstream cert is signed by
			// the enclave's intermediary CA, not by a public CA, and the
			// extra OID-based policy enforcement is what actually pins the
			// expected enclave identity.
			InsecureSkipVerify:    true,
			VerifyPeerCertificate: makeRATLSVerifier(h.caCertPool, h.insecureSkip, policy, upstreamName),
			MinVersion:            tls.VersionTLS13,
			// ServerName drives the ClientHello SNI. The upstream is
			// usually an IP address, in which case Go would otherwise
			// default to the IP literal as SNI — many enclave TLS
			// servers reject that with "tls: internal error" because
			// their cert is bound to the public hostname.
			ServerName: upstreamName,
		},
		MaxIdleConnsPerHost: 8,
		IdleConnTimeout:     h.idleTimeout,
		TLSHandshakeTimeout: 10 * time.Second,
		ForceAttemptHTTP2:   false, // enclave HTTP servers are usually HTTP/1.1
	}

	rp := httputil.NewSingleHostReverseProxy(target)
	rp.Transport = transport
	rp.ErrorLog = log.Default()
	rp.ErrorHandler = func(w http.ResponseWriter, req *http.Request, err error) {
		log.Printf("terminate: reverse proxy error for %q: %v", route.SNI, err)
		if work := h.plannedWork(route); work != nil {
			planned.Write(w, req, work)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte("502 Bad Gateway: upstream enclave unreachable\n"))
	}
	// CORS is owned at this gateway layer (see serveHTTP — we already
	// set Access-Control-Allow-* headers on the response writer for
	// allowed origins, and answer OPTIONS preflights ourselves). Some
	// upstream services (eg. confidential-ai) ship their own CORS
	// middleware so they remain usable in direct-access dev/test
	// scenarios; when proxied through here their headers would stack
	// on top of ours and the browser would reject the response with
	// "Multiple CORS header 'Access-Control-Allow-Origin' not
	// allowed". Strip the upstream copies so only the gateway's
	// values survive.
	rp.ModifyResponse = func(resp *http.Response) error {
		// Alt-Svc would tell the browser to reach this origin somewhere other
		// than the gateway. An app behind the gateway never sets that.
		resp.Header.Del("Alt-Svc")
		if work := h.plannedWork(route); work != nil {
			planned.Replace(resp, work)
		}
		// A response the enclave marked public was served in the clear on
		// a surface the app declared (its static shell or a public route);
		// the runtime owns its CORS there (an open "*" with no credentials,
		// or nothing). Keep the runtime's headers; the writer reconciles
		// them with the gateway's own injection (reconcilePublicCORS).
		if isPublicResponse(resp.Header) {
			resp.Header.Del("Access-Control-Allow-Credentials")
			return nil
		}
		for _, h := range []string{
			"Access-Control-Allow-Origin",
			"Access-Control-Allow-Credentials",
			"Access-Control-Allow-Methods",
			"Access-Control-Allow-Headers",
			"Access-Control-Expose-Headers",
			"Access-Control-Max-Age",
		} {
			resp.Header.Del(h)
		}
		// Vary may legitimately include non-Origin tokens from the
		// upstream (Accept-Encoding etc). Strip just the Origin
		// token so the gateway's own "Vary: Origin" header is the
		// only mention of it.
		if vs := resp.Header.Values("Vary"); len(vs) > 0 {
			resp.Header.Del("Vary")
			for _, line := range vs {
				kept := make([]string, 0, 2)
				for _, tok := range strings.Split(line, ",") {
					t := strings.TrimSpace(tok)
					if t == "" || strings.EqualFold(t, "Origin") {
						continue
					}
					kept = append(kept, t)
				}
				if len(kept) > 0 {
					resp.Header.Add("Vary", strings.Join(kept, ", "))
				}
			}
		}
		return nil
	}
	// Strip hop-by-hop headers and inject session-relay-friendly defaults.
	originalDirector := rp.Director
	rp.Director = func(req *http.Request) {
		originalDirector(req)
		req.Host = upstreamName // upstream may use it for vhost routing
		req.Header.Del("X-Forwarded-Proto")
		req.Header.Set("X-Forwarded-Proto", "https")
		// Trusted terminate marker: tells the enclave that a party other
		// than the client terminated TLS on this leg, so plaintext app
		// bodies must be refused (sealed-CBOR only). Always strip any
		// client-supplied value first — clients must not be able to
		// unset it, and a client *setting* it only makes its own
		// requests stricter. Splice mode is pure L4 and cannot inject
		// headers, which is exactly what makes absence trustworthy.
		req.Header.Del("X-Privasys-Edge")
		req.Header.Set("X-Privasys-Edge", "terminate")
		// The reverse proxy removes every header the Connection header
		// names, after this function returns. A client could otherwise
		// name the marker (or the forwarding headers) there and have it
		// dropped on the way to the enclave.
		keepGatewayHeaders(req.Header)
	}

	h.proxies[key] = &upstreamProxy{policyHash: policyHash, rp: rp}
	return rp, nil
}

// makeRATLSVerifier returns a VerifyPeerCertificate that enforces the
// expected-OID policy on the leaf cert. It deliberately does NOT verify
// challenge-response (deterministic-path certs only) — that path is
// reserved for RA-TLS-capable clients in splice mode.
func makeRATLSVerifier(caPool *x509.CertPool, insecureSkip bool, policy *PolicyDoc, sni string) func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
	return func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
		if len(rawCerts) == 0 {
			return fmt.Errorf("upstream presented no certificate")
		}
		leaf, err := x509.ParseCertificate(rawCerts[0])
		if err != nil {
			upstreamHandshakes.WithLabelValues("parse_error").Inc()
			return fmt.Errorf("parse leaf: %w", err)
		}

		// The chain must end at the platform's CA. A handler built with
		// neither a CA nor the explicit test switch refuses every upstream:
		// it never falls back to accepting any certificate.
		if !insecureSkip {
			if caPool == nil {
				upstreamHandshakes.WithLabelValues("chain_invalid").Inc()
				return fmt.Errorf("no upstream CA configured: upstream certificate cannot be checked")
			}
			intermediates := x509.NewCertPool()
			for _, raw := range rawCerts[1:] {
				if c, err := x509.ParseCertificate(raw); err == nil {
					intermediates.AddCert(c)
				}
			}
			opts := x509.VerifyOptions{
				Roots:         caPool,
				Intermediates: intermediates,
				CurrentTime:   time.Now(),
				KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			}
			if _, err := leaf.Verify(opts); err != nil {
				upstreamHandshakes.WithLabelValues("chain_invalid").Inc()
				return fmt.Errorf("upstream chain invalid: %w", err)
			}
		}

		// Enforce expected OID policy. For each oid in the policy, the leaf
		// must carry an extension with the same value (hex-encoded match).
		if policy != nil && len(policy.ExpectedOIDs) > 0 {
			present := indexExtensions(leaf)
			for oid, expectedHex := range policy.ExpectedOIDs {
				got, ok := present[oid]
				if !ok {
					upstreamHandshakes.WithLabelValues("oid_missing").Inc()
					return fmt.Errorf("attestation policy: oid %s missing from upstream cert", oid)
				}
				want, err := hex.DecodeString(strings.TrimPrefix(expectedHex, "0x"))
				if err != nil {
					return fmt.Errorf("attestation policy: invalid hex for oid %s: %w", oid, err)
				}
				if !bytesEqual(got, want) {
					upstreamHandshakes.WithLabelValues("oid_mismatch").Inc()
					return fmt.Errorf("attestation policy: oid %s mismatch", oid)
				}
			}
		}
		upstreamHandshakes.WithLabelValues("ok").Inc()
		_ = sni
		return nil
	}
}

func indexExtensions(c *x509.Certificate) map[string][]byte {
	out := make(map[string][]byte, len(c.Extensions))
	for _, e := range c.Extensions {
		out[e.Id.String()] = e.Value
	}
	return out
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func parsePolicy(raw json.RawMessage) (*PolicyDoc, error) {
	if len(raw) == 0 {
		return &PolicyDoc{}, nil
	}
	var p PolicyDoc
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, err
	}
	return &p, nil
}

func hashPolicy(raw json.RawMessage) string {
	if len(raw) == 0 {
		return "empty"
	}
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:8])
}

func isClosedConn(err error) bool {
	if err == nil {
		return false
	}
	s := err.Error()
	return strings.Contains(s, "use of closed network connection") ||
		strings.Contains(s, "connection reset by peer")
}

func writeStatus(w io.Writer, code int, msg string) {
	body := fmt.Sprintf("%d %s\n", code, msg)
	fmt.Fprintf(w, "HTTP/1.1 %d %s\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		code, http.StatusText(code), len(body), body)
}

// quarantined reports whether route is quarantined, either as it was when
// the connection was opened or in the live route table.
func (h *Handler) quarantined(route routetable.Route) bool {
	if route.Quarantined() {
		return true
	}
	if h.lookup == nil {
		return false
	}
	live, ok := h.lookup(route.SNI)
	return ok && live.Quarantined()
}

// retired reports whether route, resolved when its connection was accepted,
// must no longer be served: its host's traffic now goes somewhere else or
// must prove something else, or the host is gone for good. A host that is
// only missing from the feed for a moment is still served on the connections
// already open (routetable.Table.Superseded).
func (h *Handler) retired(route routetable.Route) bool {
	if h.superseded != nil {
		return h.superseded(route)
	}
	if h.lookup == nil {
		return false
	}
	live, ok := h.lookup(route.SNI)
	return !ok || live.Target() != route.Target()
}

// maintenance is the notice to show for route according to the live table,
// which a connection accepted before the deployment began does not carry.
func (h *Handler) maintenance(route routetable.Route) *routetable.Maintenance {
	if h.lookup != nil {
		live, ok := h.lookup(route.SNI)
		if !ok {
			return nil
		}
		route = live
	}
	return route.MaintenanceNow(time.Now())
}

// corsRefusalHeaders lets a cross-origin SDK of an allowed origin read an
// answer the gateway gives itself.
func (h *Handler) corsRefusalHeaders(req *http.Request) http.Header {
	origin := req.Header.Get("Origin")
	if origin == "" || !h.isAllowedOrigin(origin) {
		return nil
	}
	extra := http.Header{}
	extra.Set("Access-Control-Allow-Origin", origin)
	extra.Set("Access-Control-Allow-Credentials", "true")
	extra.Set("Access-Control-Expose-Headers", "Retry-After")
	extra.Set("Vary", "Origin")
	return extra
}

// plannedWork is the work announced on route in the live table, which a
// proxy built before the announcement does not carry.
func (h *Handler) plannedWork(route routetable.Route) *routetable.PlannedWork {
	if h.lookup != nil {
		live, ok := h.lookup(route.SNI)
		if !ok {
			return nil
		}
		route = live
	}
	return route.PlannedNow(time.Now())
}

// refuseQuarantined answers req with the quarantine 503 and records it.
func (h *Handler) refuseQuarantined(w io.Writer, req *http.Request, route routetable.Route) {
	quarantine.Refused(route.SNI, quarantine.ModeTerminate)
	log.Printf("terminate: refused %s %s for %q: route quarantined", req.Method, req.URL.Path, route.SNI)
	var extra http.Header
	if origin := req.Header.Get("Origin"); origin != "" && h.isAllowedOrigin(origin) {
		extra = http.Header{}
		extra.Set("Access-Control-Allow-Origin", origin)
		extra.Set("Access-Control-Allow-Credentials", "true")
		extra.Set("Access-Control-Expose-Headers", "Retry-After")
		extra.Set("Vary", "Origin")
	}
	if err := quarantine.WriteHTTP(w, req, extra); err != nil && !isClosedConn(err) {
		log.Printf("terminate: write quarantine refusal for %q: %v", route.SNI, err)
	}
}

// isAllowedOrigin reports whether origin is in the gateway's allow-list.
func (h *Handler) isAllowedOrigin(origin string) bool {
	if origin == "" {
		return false
	}
	if _, ok := h.corsOrigins[origin]; ok {
		return true
	}
	if len(h.corsSuffixes) == 0 {
		return false
	}
	host := originHost(origin)
	if host == "" {
		return false
	}
	for _, suf := range h.corsSuffixes {
		if host == suf {
			return true
		}
		if strings.HasSuffix(host, "."+suf) && !h.underAppDomain(host, suf) {
			return true
		}
	}
	return false
}

// underAppDomain reports whether host is a tenant app's origin that the
// wildcard suffix suf only reaches by spanning an app domain: a suffix entry
// such as "*.privasys.org" is meant for the platform's own sites, never for
// every app under "*.apps.privasys.org". Apps are recognised two ways:
//
//   - a configured app domain (Options.AppDomains) lies between host and suf;
//   - by convention, a label between host's leftmost label and suf is "apps"
//     or starts with "apps-" (apps.privasys.org, apps-test.privasys.org,
//     apps.test.privasys.org).
//
// A suffix entry at or under the app domain itself ("*.apps.privasys.org")
// still matches its apps, and exact entries are never affected.
func (h *Handler) underAppDomain(host, suf string) bool {
	for _, d := range h.appDomains {
		if strings.HasSuffix(host, "."+d) && d != suf && strings.HasSuffix(d, "."+suf) {
			return true
		}
	}
	rest := strings.TrimSuffix(host, "."+suf)
	labels := strings.Split(rest, ".")
	for _, l := range labels[1:] {
		if l == "apps" || strings.HasPrefix(l, "apps-") {
			return true
		}
	}
	return false
}

// parseWildcardOrigin recognises wildcard CORS entries of the form
// "*.example.com" or "https://*.example.com" and returns the bare
// host suffix (without the leading dot or scheme). Returns ok=false
// for plain origins so the caller falls back to exact match.
func parseWildcardOrigin(spec string) (string, bool) {
	s := strings.TrimSpace(spec)
	// Strip optional scheme://
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	// Strip optional :port (we only want the host suffix).
	if i := strings.Index(s, ":"); i >= 0 {
		s = s[:i]
	}
	// Strip optional trailing path (origin headers should not have
	// one but be defensive).
	if i := strings.Index(s, "/"); i >= 0 {
		s = s[:i]
	}
	if !strings.HasPrefix(s, "*.") {
		return "", false
	}
	suf := strings.ToLower(strings.TrimPrefix(s, "*."))
	if suf == "" {
		return "", false
	}
	return suf, true
}

// originHost extracts the host (no scheme, no port) from an Origin
// header value, lower-cased. Returns "" if the value is malformed.
func originHost(origin string) string {
	s := origin
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.Index(s, "/"); i >= 0 {
		s = s[:i]
	}
	if i := strings.Index(s, ":"); i >= 0 {
		s = s[:i]
	}
	return strings.ToLower(s)
}

// writeCORSPreflight writes a 204 response with the standard CORS
// preflight headers, echoing back the Access-Control-Request-* values
// the browser sent. Caller has already checked the origin is allowed.
func writeCORSPreflight(w io.Writer, req *http.Request) {
	origin := req.Header.Get("Origin")
	method := req.Header.Get("Access-Control-Request-Method")
	if method == "" {
		method = "GET, POST, PUT, DELETE, OPTIONS"
	}
	headers := req.Header.Get("Access-Control-Request-Headers")
	if headers == "" {
		headers = "Authorization, Content-Type, Accept"
	}
	fmt.Fprintf(w,
		"HTTP/1.1 204 No Content\r\n"+
			"Access-Control-Allow-Origin: %s\r\n"+
			"Access-Control-Allow-Methods: %s\r\n"+
			"Access-Control-Allow-Headers: %s\r\n"+
			"Access-Control-Allow-Credentials: true\r\n"+
			"Access-Control-Max-Age: 600\r\n"+
			"Vary: Origin\r\n"+
			"Content-Length: 0\r\n"+
			"\r\n",
		origin, method, headers,
	)
}

// keepGatewayHeaders removes from the Connection header every token that
// names a header the gateway sets for the enclave (X-Privasys-*,
// X-Forwarded-*, Forwarded, Host), so the hop-by-hop removal that follows
// cannot drop them. Other tokens (close, keep-alive, upgrade) stay.
func keepGatewayHeaders(h http.Header) {
	values := h.Values("Connection")
	if len(values) == 0 {
		return
	}
	var kept []string
	for _, v := range values {
		for _, tok := range strings.Split(v, ",") {
			tok = strings.TrimSpace(tok)
			if tok == "" || gatewaySetsHeader(tok) {
				continue
			}
			kept = append(kept, tok)
		}
	}
	h.Del("Connection")
	if len(kept) > 0 {
		h.Set("Connection", strings.Join(kept, ", "))
	}
}

func gatewaySetsHeader(name string) bool {
	n := strings.ToLower(name)
	return strings.HasPrefix(n, "x-privasys-") || strings.HasPrefix(n, "x-forwarded-") ||
		n == "forwarded" || n == "host"
}
