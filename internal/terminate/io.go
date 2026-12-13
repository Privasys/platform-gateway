package terminate

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// prefixConn wraps a net.Conn replaying buffered bytes from buf before
// reading from Conn. The terminate package needs its own copy because
// proxy.PrefixConn lives in a sibling package and we want to keep the
// type-assertion path clean for the TLS server.
type prefixConn struct {
	net.Conn
	buf []byte
}

func newPrefixConn(c net.Conn, buf []byte) *prefixConn {
	cp := make([]byte, len(buf))
	copy(cp, buf)
	return &prefixConn{Conn: c, buf: cp}
}

func (c *prefixConn) Read(b []byte) (int, error) {
	if len(c.buf) > 0 {
		n := copy(b, c.buf)
		c.buf = c.buf[n:]
		return n, nil
	}
	return c.Conn.Read(b)
}

// connResponseWriter implements http.ResponseWriter by writing directly to
// the underlying TLS connection in HTTP/1.1 format. We use it instead of
// the stdlib http.Server because we already own the TLS conn (we
// terminated the handshake by hand so we could splice the ClientHello).
type connResponseWriter struct {
	conn           net.Conn
	br             *bufio.Reader
	bw             *bufio.Writer
	header         http.Header
	status         int
	wroteHeader    bool
	closeRequested bool
	chunked        bool
	bodyBuf        []byte
	bodyBuffered   bool
	hijacked       bool
	// own holds the headers the gateway itself set before handing the
	// writer to the reverse proxy (see keepOwnHeaders).
	own http.Header
	// head is set for a HEAD request; noBody once the response is one that
	// carries no body (HEAD, 204, 304): it is then neither framed nor
	// terminated as chunked, and nothing written to it is sent.
	head   bool
	noBody bool
}

func newConnResponseWriter(c net.Conn, br *bufio.Reader) *connResponseWriter {
	return &connResponseWriter{
		conn:   c,
		br:     br,
		bw:     bufio.NewWriter(c),
		header: make(http.Header),
		status: 200,
	}
}

// Hijack lets httputil.ReverseProxy take over the connection to proxy a
// WebSocket upgrade (a sealed session-relay WebSocket) through to the enclave.
// It returns the raw TLS conn plus a ReadWriter over the SAME request reader
// (so any bytes already buffered past the request headers are preserved) and
// the response writer. After this the serveHTTP loop must stop touching the
// conn — the proxy owns it. Clears the request deadline the loop set.
func (w *connResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	w.hijacked = true
	// Flush anything already written through this writer (the WebSocket
	// accept path writes its 101 via WriteHeader immediately before
	// hijacking and relies on the server to put it on the wire).
	if err := w.bw.Flush(); err != nil {
		return nil, nil, err
	}
	w.conn.SetReadDeadline(time.Time{})
	w.conn.SetWriteDeadline(time.Time{})
	return w.conn, bufio.NewReadWriter(w.br, w.bw), nil
}

func (w *connResponseWriter) Header() http.Header { return w.header }

// keepOwnHeaders records the headers set so far as the gateway's own. They
// are on the final response whatever the upstream sends before it.
func (w *connResponseWriter) keepOwnHeaders() { w.own = w.header.Clone() }

func (w *connResponseWriter) WriteHeader(code int) {
	if w.wroteHeader {
		return
	}
	// An interim response (103 Early Hints, 100 Continue) is not forwarded:
	// the one response this writer frames is the final one. The reverse
	// proxy copies the interim headers into the map it got from Header()
	// and clears that map afterwards, so the writer moves to a fresh map
	// holding only the gateway's own headers. 101 is the WebSocket accept,
	// written immediately before a hijack, and stays as it was.
	if code >= 100 && code < 200 && code != http.StatusSwitchingProtocols {
		if w.own != nil {
			w.header = w.own.Clone()
		}
		return
	}
	w.wroteHeader = true
	w.status = code
	// A response the enclave served in the clear on a declared surface
	// carries the runtime's CORS decision; the gateway's own injection
	// (set before the proxy ran) must not stack on it or add credentials.
	reconcilePublicCORS(w.header)

	// Decide on transfer encoding. If Content-Length is set, use it.
	// Otherwise fall back to chunked so we can stream SSE/long bodies.
	// 1xx responses (the 101 Switching Protocols written by the WebSocket
	// accept before hijacking) carry no body and must not be framed.
	w.noBody = w.head || code == http.StatusNoContent || code == http.StatusNotModified
	if code >= 200 && !w.noBody && w.header.Get("Content-Length") == "" && w.header.Get("Transfer-Encoding") == "" {
		w.chunked = true
		w.header.Set("Transfer-Encoding", "chunked")
	}
	if strings.EqualFold(w.header.Get("Connection"), "close") {
		w.closeRequested = true
	}

	w.conn.SetWriteDeadline(time.Now().Add(60 * time.Second))
	fmt.Fprintf(w.bw, "HTTP/1.1 %d %s\r\n", code, http.StatusText(code))
	for k, vs := range w.header {
		for _, v := range vs {
			fmt.Fprintf(w.bw, "%s: %s\r\n", k, v)
		}
	}
	w.bw.WriteString("\r\n")
}

func (w *connResponseWriter) Write(p []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(200)
	}
	if w.noBody {
		return len(p), nil
	}
	if w.chunked {
		// Emit a single chunk per Write call.
		fmt.Fprintf(w.bw, "%s\r\n", strconv.FormatInt(int64(len(p)), 16))
		n, err := w.bw.Write(p)
		w.bw.WriteString("\r\n")
		// Streaming responses (SSE) need Flush after each chunk.
		_ = w.bw.Flush()
		return n, err
	}
	return w.bw.Write(p)
}

// Flush implements http.Flusher so streaming handlers (SSE) work.
func (w *connResponseWriter) Flush() {
	if !w.wroteHeader {
		w.WriteHeader(200)
	}
	_ = w.bw.Flush()
}

// flushClose finalises the response (closes chunked stream) and flushes.
func (w *connResponseWriter) flushClose(req *http.Request) {
	if !w.wroteHeader {
		w.WriteHeader(200)
	}
	if w.chunked {
		w.bw.WriteString("0\r\n\r\n")
	}
	_ = w.bw.Flush()
	w.conn.SetWriteDeadline(time.Time{})
}

// errHeaderTooLarge ends a request whose line and headers exceed the budget.
var errHeaderTooLarge = errors.New("request line and headers too large")

// headerLimitReader caps the bytes read while a request line and headers are
// being parsed. http.ReadRequest has no bound of its own (net/http's
// MaxHeaderBytes belongs to http.Server), so the budget is set before each
// request and lifted once its headers are read: the body, a hijacked
// WebSocket and the sealed mux stream read through it unbounded.
type headerLimitReader struct {
	r         io.Reader
	limited   bool
	remaining int64
}

// limit starts a fresh budget of n bytes.
func (l *headerLimitReader) limit(n int64) {
	l.limited = true
	l.remaining = n
}

// unlimit lifts the budget.
func (l *headerLimitReader) unlimit() {
	l.limited = false
}

func (l *headerLimitReader) Read(p []byte) (int, error) {
	if !l.limited {
		return l.r.Read(p)
	}
	if l.remaining <= 0 {
		return 0, errHeaderTooLarge
	}
	if int64(len(p)) > l.remaining {
		p = p[:l.remaining]
	}
	n, err := l.r.Read(p)
	l.remaining -= int64(n)
	return n, err
}
