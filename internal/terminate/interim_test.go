package terminate

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Privasys/platform-gateway/internal/routetable"
)

// TestInterimResponseLeavesOneFramedResponse checks that an interim response
// from the app (103 Early Hints, 100 Continue) reaches the browser as nothing:
// the browser gets the one final response, framed, with the gateway's own CORS
// headers, and the next request on the same connection is answered in step.
func TestInterimResponseLeavesOneFramedResponse(t *testing.T) {
	// A body that would read as a response of its own if it were sent
	// without framing.
	const body = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nAccess-Control-Allow-Origin: *\r\nSet-Cookie: a=b\r\n\r\nhi"
	const origin = "https://chat.privasys.org"

	for _, interim := range []int{http.StatusEarlyHints, http.StatusContinue} {
		for _, withLength := range []bool{false, true} {
			t.Run(fmt.Sprintf("%d/length=%v", interim, withLength), func(t *testing.T) {
				srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Link", "</style.css>; rel=preload")
					w.Header().Set("Access-Control-Allow-Origin", "https://elsewhere.example")
					w.WriteHeader(interim)
					w.Header().Del("Link")
					w.Header().Del("Access-Control-Allow-Origin")
					if withLength {
						w.Header().Set("Content-Length", fmt.Sprint(len(body)))
					}
					w.Header().Set("Alt-Svc", `h3="elsewhere.example:443"`)
					_, _ = w.Write([]byte(body))
				}))
				defer srv.Close()
				route := routetable.Route{SNI: quarantineTestHost, Upstream: srv.Listener.Addr().String()}
				h := newTestHandler(t, func(string) (routetable.Route, bool) { return route, true })
				tc, br := terminatedClient(t, h, route)

				for i := 0; i < 2; i++ {
					req := mustRequest(t, http.MethodGet, "")
					req.Header.Set("Origin", origin)
					resp, got := roundTrip(t, tc, br, req)
					if resp.StatusCode != http.StatusOK {
						t.Fatalf("request %d: status %d, want the final 200", i, resp.StatusCode)
					}
					if got != body {
						t.Fatalf("request %d: body %q, want the app's body whole", i, got)
					}
					if v := resp.Header.Values("Access-Control-Allow-Origin"); len(v) != 1 || v[0] != origin {
						t.Fatalf("request %d: Access-Control-Allow-Origin %q, want the gateway's own", i, v)
					}
					if resp.Header.Get("Access-Control-Allow-Credentials") != "true" {
						t.Fatalf("request %d: the gateway's credentials header is missing", i)
					}
					if resp.Header.Get("Link") != "" {
						t.Fatalf("request %d: a header of the interim response is on the final one", i)
					}
					if resp.Header.Get("Set-Cookie") != "" {
						t.Fatalf("request %d: the body was read as headers", i)
					}
					if resp.Header.Get("Alt-Svc") != "" {
						t.Fatalf("request %d: the app's Alt-Svc reached the browser", i)
					}
				}
				if n := br.Buffered(); n != 0 {
					t.Fatalf("%d stray bytes after the last response", n)
				}
			})
		}
	}
}

// TestBodylessResponseLeavesNothingBehind checks that a response without a
// body (204, 304, the answer to HEAD) is not followed by a chunked terminator,
// so the next response on the connection starts where the browser expects it.
func TestBodylessResponseLeavesNothingBehind(t *testing.T) {
	for _, c := range []struct {
		method string
		code   int
	}{{http.MethodGet, http.StatusNoContent}, {http.MethodGet, http.StatusNotModified}, {http.MethodHead, http.StatusOK}} {
		t.Run(fmt.Sprintf("%s/%d", c.method, c.code), func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/after" {
					_, _ = w.Write([]byte("after"))
					return
				}
				w.WriteHeader(c.code)
			}))
			defer srv.Close()
			route := routetable.Route{SNI: quarantineTestHost, Upstream: srv.Listener.Addr().String()}
			h := newTestHandler(t, func(string) (routetable.Route, bool) { return route, true })
			tc, br := terminatedClient(t, h, route)

			resp, _ := roundTrip(t, tc, br, mustRequest(t, c.method, ""))
			if resp.StatusCode != c.code {
				t.Fatalf("status %d, want %d", resp.StatusCode, c.code)
			}
			if te := resp.TransferEncoding; len(te) != 0 {
				t.Fatalf("a response without a body is framed as %v", te)
			}
			if n := br.Buffered(); n != 0 {
				stray, _ := br.Peek(n)
				t.Fatalf("stray bytes after the response: %q", stray)
			}
			next := mustRequest(t, http.MethodGet, "")
			next.URL.Path = "/after"
			resp, body := roundTrip(t, tc, br, next)
			if resp.StatusCode != http.StatusOK || body != "after" {
				t.Fatalf("next response: %d %q", resp.StatusCode, body)
			}
		})
	}
}
