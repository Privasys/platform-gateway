package maintenance

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Privasys/platform-gateway/internal/routetable"
)

func write(t *testing.T, accept, method string, m *routetable.Maintenance, extra http.Header) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, "https://app.apps.example.org/some/page", nil)
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	rec := httptest.NewRecorder()
	rec.Header().Set("Set-Cookie", "left=over")
	Write(rec, req, m, extra)
	return rec
}

// The owner's text is shown as text. Markup, script and links in it stay
// characters on the page, and the page allows no script whatever it holds.
func TestPageShowsOwnerTextAsPlainText(t *testing.T) {
	m := &routetable.Maintenance{
		Until:   time.Date(2026, 12, 9, 10, 30, 0, 0, time.UTC),
		App:     `Shop <img src=x onerror=alert(1)>`,
		Message: "Back soon.\n<script>alert(1)</script> See https://evil.example/login and <a href=\"https://evil.example\">here</a> \"quoted\" & more",
	}
	rec := write(t, "text/html,application/xhtml+xml", http.MethodGet, m, nil)
	body := rec.Body.String()

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status %d, want 503", rec.Code)
	}
	for _, forbidden := range []string{"<script", "<img", "<a ", "href=\"", "onerror=alert(1)>", "javascript:"} {
		if strings.Contains(body, forbidden) {
			t.Errorf("the page contains %q:\n%s", forbidden, body)
		}
	}
	for _, shown := range []string{
		"Shop &lt;img src=x onerror=alert(1)&gt;",
		"&lt;script&gt;alert(1)&lt;/script&gt;",
		"https://evil.example/login",
		"Back soon.\n",
		"Maintenance notice from the platform, with a message from this app's owner:",
		"is being updated and will be back shortly.</p>",
	} {
		if !strings.Contains(body, shown) {
			t.Errorf("the page lacks %q:\n%s", shown, body)
		}
	}

	h := rec.Header()
	want := map[string]string{
		"Content-Type":            "text/html; charset=utf-8",
		"Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; img-src data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
		"Cache-Control":           "no-store",
		"Retry-After":             "30",
		"X-Content-Type-Options":  "nosniff",
		"Referrer-Policy":         "no-referrer",
	}
	for k, v := range want {
		if h.Get(k) != v {
			t.Errorf("%s = %q, want %q", k, h.Get(k), v)
		}
	}
	if h.Get("Set-Cookie") != "" {
		t.Errorf("a cookie is set: %q", h.Get("Set-Cookie"))
	}
}

// Characters that change how text reads, or that are not text at all, are
// dropped, and the text is cut at its limit, whatever the control plane sent.
func TestOwnerTextIsCleanedAndLimited(t *testing.T) {
	m := &routetable.Maintenance{
		Until:   time.Now().Add(10 * time.Minute),
		App:     "Shop\nSecond line\u202Edetrevni",
		Message: "a\u202Eb\u200Bc\x00d\x1be\u2028f\r\ng\tend" + strings.Repeat("x", 400),
	}
	rec := write(t, "text/html", http.MethodGet, m, nil)
	body := rec.Body.String()
	for _, r := range []string{"\u202E", "\u200B", "\x00", "\x1b", "\u2028", "\r"} {
		if strings.Contains(body, r) {
			t.Errorf("the page contains %q", r)
		}
	}
	if !strings.Contains(body, "Shop Second linedetrevni is being updated") {
		t.Errorf("app name not flattened to one line:\n%s", body)
	}
	if !strings.Contains(body, "abcdef\ng end"+strings.Repeat("x", 280-len("abcdef\ng end"))+"</p>") {
		t.Errorf("message not cleaned or not cut at 280 characters:\n%s", body)
	}
}

// A request that did not ask for a page gets JSON, with the same status and
// caching rules; a HEAD gets the headers only.
func TestJSONAnswer(t *testing.T) {
	until := time.Date(2026, 12, 9, 10, 30, 0, 0, time.UTC)
	m := &routetable.Maintenance{Until: until, App: "Shop", Message: `<b>back</b> at "ten"`}
	extra := http.Header{"Access-Control-Allow-Origin": {"https://chat.privasys.org"}}
	rec := write(t, "application/json", http.MethodPost, m, extra)
	if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("status %d, type %q", rec.Code, rec.Header().Get("Content-Type"))
	}
	if rec.Header().Get("Content-Security-Policy") != "" {
		t.Error("a content policy on a JSON answer")
	}
	if rec.Header().Get("Access-Control-Allow-Origin") != "https://chat.privasys.org" || rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("Retry-After") != "30" {
		t.Errorf("headers: %v", rec.Header())
	}
	var got map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got["error"] != "maintenance" || got["expected_until"] != "2026-12-09T10:30:00Z" || got["owner_notice"] != `<b>back</b> at "ten"` {
		t.Errorf("body: %v", got)
	}

	head := write(t, "text/html", http.MethodHead, m, nil)
	if head.Code != http.StatusServiceUnavailable || head.Body.Len() != 0 || head.Header().Get("Content-Length") == "0" {
		t.Errorf("HEAD: status %d, body %d bytes, length %q", head.Code, head.Body.Len(), head.Header().Get("Content-Length"))
	}

	// No owner's message: no notice block on the page, no field in the JSON.
	bare := &routetable.Maintenance{Until: until}
	if body := write(t, "text/html", http.MethodGet, bare, nil).Body.String(); strings.Contains(body, "class=\"notice\"") || !strings.Contains(body, "This app is being updated") {
		t.Errorf("page without a message:\n%s", body)
	}
	if body := write(t, "", http.MethodGet, bare, nil).Body.String(); strings.Contains(body, "owner_notice") {
		t.Errorf("JSON without a message: %s", body)
	}
}

// The owner's words are data, never the source of a template or a format:
// text that looks like a placeholder comes out as the characters it is.
func TestOwnerTextIsNeverExpanded(t *testing.T) {
	// Under the 100 characters an app name is cut at, so both places show it whole.
	const tricky = "{env.HOME} {file./etc/hostname} %s %d %v {{.}} {{.App}} {{template \"x\"}} ${HOME} $(id)"
	m := &routetable.Maintenance{Until: time.Now().Add(10 * time.Minute), App: tricky, Message: tricky}

	page := write(t, "text/html", http.MethodGet, m, nil).Body.String()
	escaped := strings.ReplaceAll(tricky, `"`, "&#34;")
	if n := strings.Count(page, escaped); n != 2 {
		t.Errorf("the page shows the text literally %d times, want 2 (name and message):\n%s", n, page)
	}
	for _, expanded := range []string{"%!s", "%!d", "%!v", "MISSING", "<no value>"} {
		if strings.Contains(page, expanded) {
			t.Errorf("the page contains %q: the text went through a format or a template", expanded)
		}
	}

	var got map[string]string
	if err := json.Unmarshal(write(t, "application/json", http.MethodGet, m, nil).Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got["owner_notice"] != tricky {
		t.Errorf("JSON notice = %q, want the text unchanged", got["owner_notice"])
	}
}

// The page states no time: the notice's end is a cap, not an estimate, and
// printing it would make a short deployment read as a long outage.
func TestPageStatesNoTime(t *testing.T) {
	m := &routetable.Maintenance{Until: time.Date(2026, 12, 9, 2, 8, 0, 0, time.UTC), App: "Shop"}
	page := write(t, "text/html", http.MethodGet, m, nil).Body.String()
	for _, s := range []string{"02:08", "UTC", "expected back", "at the latest"} {
		if strings.Contains(page, s) {
			t.Errorf("the page contains %q:\n%s", s, page)
		}
	}
	var got map[string]string
	if err := json.Unmarshal(write(t, "application/json", http.MethodGet, m, nil).Body.Bytes(), &got); err != nil || got["expected_until"] != "2026-12-09T02:08:00Z" {
		t.Errorf("JSON: %v, %v", got, err)
	}
}
