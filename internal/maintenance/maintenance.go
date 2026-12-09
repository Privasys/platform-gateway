// Package maintenance holds the gateway's answer for an app that is between
// two deployments (route state "maintenance").
//
// The gateway answers itself and opens no connection to the enclave, so
// nothing is asked of an enclave that is half deployed and the route's
// attestation policy is never relaxed. A page navigation gets a short page
// that reloads itself, any other request a JSON 503 with Retry-After.
//
// The app's name and the notice text come from the app's owner. They are
// shown as plain text under a heading of the platform's own: escaped, never
// turned into links, with no script on the page and a content policy that
// allows none.
package maintenance

import (
	"bytes"
	"encoding/json"
	"html/template"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Privasys/platform-gateway/internal/quarantine"
	"github.com/Privasys/platform-gateway/internal/routetable"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

// ErrorCode is the machine-readable error of the JSON answer.
const ErrorCode = "maintenance"

// retryAfterSeconds is how soon a client, and the page itself, tries again.
const retryAfterSeconds = 30

// Limits on the owner's text, applied here as well as by the control plane.
const (
	maxMessageRunes = 280
	maxAppRunes     = 100
)

// contentSecurityPolicy allows the page's own inline style and nothing else:
// no script, no request to any origin, no framing, no form.
const contentSecurityPolicy = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"

// The owner's text is placed by html/template, which escapes it for the place
// it lands in; white-space: pre-wrap keeps its line breaks without any markup.
var page = template.Must(template.New("maintenance").Parse(`<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="refresh" content="{{.Refresh}}">
<meta name="robots" content="noindex">
<title>Maintenance in progress</title>
<style>
:root{color-scheme:light dark}
body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#fff;color:#111;font:16px/1.5 system-ui,sans-serif}
main{max-width:30rem;padding:2rem 1.5rem}
h1{font-size:1.5rem;line-height:1.3;margin:0 0 .75rem}
p{margin:0 0 .75rem;color:#555}
.notice{white-space:pre-wrap;overflow-wrap:anywhere;color:inherit;border-left:3px solid #999;padding:.25rem 0 .25rem .75rem}
.from{font-size:.875rem}
@media (prefers-color-scheme:dark){body{background:#1c1c1e;color:#f5f5f5}p{color:#b0b0b0}}
</style></head>
<body><main><h1>Maintenance in progress</h1>
<p>{{if .App}}{{.App}}{{else}}This app{{end}} is being updated and will be back shortly.</p>
{{if .Message}}<p class="from">Maintenance notice from the platform, with a message from this app's owner:</p>
<p class="notice">{{.Message}}</p>{{end}}
<p>This page reloads on its own.</p>
</main></body></html>
`))

// plain returns s as the plain text it is shown as: at most max runes, with
// control and format characters removed (line breaks are kept when newlines
// is set, as "\n"). Format characters include the bidirectional overrides and
// zero-width characters that can make text read as something else.
func plain(s string, max int, newlines bool) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	var b strings.Builder
	n := 0
	for _, r := range s {
		if n >= max {
			break
		}
		switch {
		case r == utf8.RuneError:
			continue
		case r == '\n' && newlines:
		case r == '\n' || r == '\t':
			r = ' '
		case unicode.IsControl(r), unicode.Is(unicode.Cf, r), unicode.Is(unicode.Zl, r), unicode.Is(unicode.Zp, r):
			continue
		}
		b.WriteRune(r)
		n++
	}
	return strings.TrimSpace(b.String())
}

// answer renders the body and content type for a request with this Accept.
// The page states no time: "until" is the longest the notice may run, not an
// estimate, and a deployment usually takes under a minute. The JSON answer
// carries it as expected_until for a client that wants the bound.
func answer(accept string, m *routetable.Maintenance) (contentType string, body []byte) {
	until := m.Until.UTC()
	app, message := plain(m.App, maxAppRunes, false), plain(m.Message, maxMessageRunes, true)
	if quarantine.WantsHTML(accept) {
		var b bytes.Buffer
		if err := page.Execute(&b, map[string]any{
			"Refresh": retryAfterSeconds, "App": app, "Message": message,
		}); err == nil {
			return "text/html; charset=utf-8", b.Bytes()
		}
	}
	out := map[string]string{
		"error":          ErrorCode,
		"message":        "This application is being updated and is temporarily unavailable.",
		"expected_until": until.Format(time.RFC3339),
	}
	if message != "" {
		out["owner_notice"] = message
	}
	body, _ = json.Marshal(out)
	return "application/json", append(body, '\n')
}

// Write answers a request for an app in maintenance: 503, never cached, with
// no cookie. extra carries the cross-origin headers of an allowed origin, so
// that a browser SDK can read the answer.
func Write(w http.ResponseWriter, req *http.Request, m *routetable.Maintenance, extra http.Header) {
	contentType, body := answer(req.Header.Get("Accept"), m)
	h := w.Header()
	for k, v := range extra {
		h[k] = v
	}
	h.Set("Content-Type", contentType)
	h.Set("Content-Length", strconv.Itoa(len(body)))
	h.Set("Retry-After", strconv.Itoa(retryAfterSeconds))
	h.Set("Cache-Control", "no-store")
	h.Add("Vary", "Accept")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Del("Set-Cookie")
	if strings.HasPrefix(contentType, "text/html") {
		h.Set("Content-Security-Policy", contentSecurityPolicy)
	}
	w.WriteHeader(http.StatusServiceUnavailable)
	if req.Method != http.MethodHead {
		if _, err := w.Write(body); err != nil {
			log.Printf("maintenance: write answer: %v", err)
		}
	}
}

var answers = promauto.NewCounterVec(prometheus.CounterOpts{
	Name: "gateway_maintenance_answers_total",
	Help: "Requests and connections answered by the gateway itself because the route was in maintenance, by host and mode",
}, []string{"host", "mode"})

// Answered records one request (terminate) or connection (splice) that the
// gateway answered itself for a route in maintenance.
func Answered(host, mode string) {
	answers.WithLabelValues(strings.ToLower(host), mode).Inc()
}
