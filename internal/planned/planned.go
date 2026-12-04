// Package planned holds the gateway's answer while the platform is updating
// an app or its host and the app cannot be reached.
//
// The app keeps being served for as long as it answers: this replaces the
// 502 the gateway would otherwise give, never a response of the app. A page
// navigation gets a short page that reloads itself, any other request a JSON
// 503 with Retry-After. An adopter hostname is spliced to the enclave, so the
// gateway has no TLS session to answer on and shows nothing there.
package planned

import (
	"bytes"
	"encoding/json"
	"html/template"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Privasys/platform-gateway/internal/quarantine"
	"github.com/Privasys/platform-gateway/internal/routetable"
)

// ErrorCode is the machine-readable error of the JSON answer.
const ErrorCode = "planned_update"

// retryAfterSeconds is how soon a client, and the page itself, tries again.
const retryAfterSeconds = 30

var page = template.Must(template.New("planned").Parse(`<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="refresh" content="{{.Refresh}}">
<title>{{.Title}}</title>
<style>
:root{color-scheme:light dark}
body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#fff;color:#111;font:16px/1.5 system-ui,sans-serif}
main{max-width:30rem;padding:2rem 1.5rem}
h1{font-size:1.5rem;line-height:1.3;margin:0 0 .75rem}
p{margin:0 0 .75rem;color:#555}
a{color:inherit}
@media (prefers-color-scheme:dark){body{background:#1c1c1e;color:#f5f5f5}p{color:#b0b0b0}}
</style></head>
<body><main><h1>{{.Title}}</h1>
<p>{{if .App}}{{.App}}{{else}}This app{{end}} is being updated. {{.Expected}}</p>
<p>This page reloads on its own.</p>
{{if .StatusURL}}<p><a href="{{.StatusURL}}">See its status page</a></p>{{end}}
</main></body></html>
`))

// answer renders the body and content type for a request with this Accept.
func answer(accept string, work *routetable.PlannedWork) (contentType string, body []byte) {
	until := work.Until.UTC()
	if quarantine.WantsHTML(accept) {
		status := work.StatusURL
		if !strings.HasPrefix(status, "https://") {
			status = ""
		}
		var b bytes.Buffer
		if err := page.Execute(&b, map[string]any{
			"Title": "Planned update in progress", "Refresh": retryAfterSeconds,
			"App": work.App, "StatusURL": status,
			"Expected": "It is expected back by " + until.Format("15:04") + " UTC.",
		}); err == nil {
			return "text/html; charset=utf-8", b.Bytes()
		}
	}
	body, _ = json.Marshal(map[string]string{
		"error":          ErrorCode,
		"message":        "This application is being updated and is temporarily unavailable.",
		"expected_until": until.Format(time.RFC3339),
	})
	return "application/json", append(body, '\n')
}

func setHeaders(h http.Header, contentType string, length int) {
	h.Set("Content-Type", contentType)
	h.Set("Content-Length", strconv.Itoa(length))
	h.Set("Retry-After", strconv.Itoa(retryAfterSeconds))
	h.Set("Cache-Control", "no-store")
	h.Add("Vary", "Accept")
	h.Set("X-Content-Type-Options", "nosniff")
	if strings.HasPrefix(contentType, "text/html") {
		h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
	}
}

// Write answers a request whose upstream could not be reached.
func Write(w http.ResponseWriter, req *http.Request, work *routetable.PlannedWork) {
	contentType, body := answer(req.Header.Get("Accept"), work)
	setHeaders(w.Header(), contentType, len(body))
	w.WriteHeader(http.StatusServiceUnavailable)
	if req.Method != http.MethodHead {
		if _, err := w.Write(body); err != nil {
			log.Printf("planned: write answer: %v", err)
		}
	}
}

// Replace puts the page in the place of a 502, 503 or 504 that came back for
// a page navigation: the host is up and the app on it is not. Any other
// response, and any request that did not ask for a page, is left alone.
func Replace(resp *http.Response, work *routetable.PlannedWork) {
	switch resp.StatusCode {
	case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
	default:
		return
	}
	req := resp.Request
	if req == nil || req.Method != http.MethodGet || !quarantine.WantsHTML(req.Header.Get("Accept")) {
		return
	}
	contentType, body := answer(req.Header.Get("Accept"), work)
	_ = resp.Body.Close()
	resp.Body = io.NopCloser(bytes.NewReader(body))
	resp.ContentLength, resp.TransferEncoding = int64(len(body)), nil
	resp.StatusCode, resp.Status = http.StatusServiceUnavailable, "503 Service Unavailable"
	// Nothing of the replaced response describes this body.
	for k := range resp.Header {
		delete(resp.Header, k)
	}
	setHeaders(resp.Header, contentType, len(body))
}
