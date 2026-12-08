// Package routetable provides a thread-safe in-memory routing table
// mapping SNI hostnames to upstream backend addresses.
package routetable

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync/atomic"
	"time"
)

// Route maps an SNI hostname to an upstream backend.
//
// The gateway picks splice vs. terminate transport per-connection based on
// the client's TLS ALPN list (clients that advertise `privasys-ratls/1`
// get spliced; everything else is terminated when a public LE wildcard
// cert is loaded). There is no per-app transport hint here.
//
// AttestationPolicy is an opaque JSON document with the expected RA-TLS
// OID values to enforce on the internal leg in terminate mode. Shape:
//
//	{ "expected_oids": { "1.3.6.1.4.1.65230.2.4": "<hex>" } }
//
// State is the route's serving state. Empty (the field is absent from the
// feed) means active. StateQuarantined means the management service has
// withdrawn the enclave from service: the gateway keeps the route so it
// can answer with a clear refusal instead of "application does not
// exist", and never dials the upstream. Unknown values are treated as
// active so a newer feed cannot take routes down on an older gateway.
type Route struct {
	SNI               string          `json:"sni"`
	Upstream          string          `json:"upstream"`
	AttestationPolicy json.RawMessage `json:"attestation_policy,omitempty"`
	State             string          `json:"state,omitempty"`
	// Canonical is set on an adopter hostname: the platform hostname of the
	// app it serves. An adopter hostname is only ever spliced (Mode below);
	// a route with Canonical but no direct Mode is refused.
	Canonical string `json:"canonical,omitempty"`
	// Mode is set on an adopter hostname whose TLS ends in the enclave
	// rather than here. ModeDirect: every connection is spliced, whatever
	// its ALPN, and the enclave presents its own certificate for the name.
	// ModeDirectPending: only the ACME TLS-ALPN-01 challenge (ALPN exactly
	// acme-tls/1) is spliced, so the enclave can obtain that certificate;
	// everything else is still terminated as an alias. Empty: an alias, or
	// a platform route. The gateway never issues for a direct or pending
	// name.
	Mode string `json:"mode,omitempty"`
	// ProxyProtocol asks for a PROXY protocol v2 header ahead of a direct
	// splice, so the enclave learns the client address. The control plane
	// sets it only after the enclave confirmed it trusts this gateway's
	// address for the header, so an enclave that does not expect one never
	// gets one.
	ProxyProtocol bool `json:"proxy_protocol,omitempty"`
	// Planned is the work the platform announced on the app or its host. It
	// changes only what the gateway answers when the app cannot be reached.
	Planned *PlannedWork `json:"planned,omitempty"`
}

// PlannedWork is announced work on a route's app.
type PlannedWork struct {
	Until time.Time `json:"until"`
	// App is the app's display name, and StatusURL its public status page
	// when it has one.
	App       string `json:"app,omitempty"`
	StatusURL string `json:"status_url,omitempty"`
}

// PlannedNow is the work announced on the route that has not ended, or nil.
// The route table is pulled, so the end is checked here as well.
func (r Route) PlannedNow(now time.Time) *PlannedWork {
	if r.Planned == nil || !now.Before(r.Planned.Until) {
		return nil
	}
	return r.Planned
}

// Route modes for adopter hostnames (see Route.Mode).
const (
	ModeDirect        = "direct"
	ModeDirectPending = "direct-pending"
)

// IsDirect reports whether every connection on this route is spliced.
func (r Route) IsDirect() bool { return r.Mode == ModeDirect }

// IsDirectPending reports whether only the ACME challenge is spliced.
func (r Route) IsDirectPending() bool { return r.Mode == ModeDirectPending }

// IsAlias reports whether this route is an adopter hostname standing in for
// a platform app hostname.
func (r Route) IsAlias() bool { return r.Canonical != "" && r.Canonical != r.SNI }

// UpstreamName is the hostname the upstream enclave knows itself by: the
// canonical app hostname for an alias route, else the route's own SNI.
func (r Route) UpstreamName() string {
	if r.IsAlias() {
		return r.Canonical
	}
	return r.SNI
}

// Target says where a route sends its traffic, how, and what the enclave
// there must prove: the upstream, the name the enclave answers to, the mode,
// whether a PROXY header precedes the traffic, and the attestation policy.
// Two routes with the same Target are served the same way; a connection opened
// for one Target must never outlive a change to another. That includes a
// change of policy alone: a connection verified under the old policy says
// nothing about the new one.
func (r Route) Target() string {
	pp := "0"
	if r.ProxyProtocol {
		pp = "1"
	}
	return r.Upstream + "|" + r.UpstreamName() + "|" + r.Mode + "|" + pp + "|" + string(r.AttestationPolicy)
}

// StateQuarantined marks a route whose enclave is withdrawn from service.
const StateQuarantined = "quarantined"

// Quarantined reports whether the route must be refused without dialing
// the upstream.
func (r Route) Quarantined() bool {
	return r.State == StateQuarantined
}

// Table is a lock-free routing table. Updates swap the entire map atomically.
type Table struct {
	routes      atomic.Pointer[map[string]Route]
	version     atomic.Pointer[string]
	count       atomic.Int64
	quarantined atomic.Int64

	onQuarantine atomic.Pointer[func(host string)]
	onRetired    atomic.Pointer[func(old Route)]
}

// OnQuarantine sets fn to be called, after the new table is in place, for
// every host an Update newly marks quarantined (it was active before). It
// lets the gateway cut connections already open to that host. fn must not
// block for long: it runs on the updating goroutine.
func (t *Table) OnQuarantine(fn func(host string)) {
	t.onQuarantine.Store(&fn)
}

// OnRetired sets fn to be called, after the new table is in place, with
// every route an Update retires: its host left the table, or its Target
// changed (another upstream, upstream name, mode or attestation policy). It
// lets the gateway close the connections it holds for the old route and drop
// whatever it cached for it (pooled connections, verifiers). fn must not
// block for long: it runs on the updating goroutine.
func (t *Table) OnRetired(fn func(old Route)) {
	t.onRetired.Store(&fn)
}

// New creates an empty routing table.
func New() *Table {
	t := &Table{}
	empty := make(map[string]Route)
	t.routes.Store(&empty)
	v := ""
	t.version.Store(&v)
	return t
}

// Lookup returns the route for the given SNI hostname.
// Returns (Route{}, false) if no route exists.
//
// SNI hostnames are ASCII case-insensitive per RFC 6066, and TLS clients
// (rustls, Go crypto/tls, browsers) typically lowercase the SNI before
// sending it. The lookup key is canonicalized to lowercase to match.
func (t *Table) Lookup(sni string) (Route, bool) {
	m := t.routes.Load()
	r, ok := (*m)[strings.ToLower(sni)]
	return r, ok
}

// LookupUpstream is a compatibility helper that returns just the upstream
// address. Prefer Lookup when the caller needs the mode/policy as well.
func (t *Table) LookupUpstream(sni string) (string, bool) {
	r, ok := t.Lookup(sni)
	if !ok {
		return "", false
	}
	return r.Upstream, true
}

// Update replaces the entire routing table with the given routes.
// Returns true if the table changed.
func (t *Table) Update(routes []Route, version string) bool {
	currentVersion := t.version.Load()
	if currentVersion != nil && *currentVersion == version && version != "" {
		return false
	}

	m := make(map[string]Route, len(routes))
	var quarantined int64
	for _, r := range routes {
		if r.Quarantined() {
			quarantined++
		}
		// Last write wins. Duplicate SNIs (e.g. legacy apps row + an
		// app_deployments row) are tolerated; mgmt-service is responsible
		// for not emitting conflicting upstreams.
		//
		// SNI is ASCII case-insensitive (RFC 6066); store keys lowercase
		// so Lookup matches what TLS clients actually transmit.
		m[strings.ToLower(r.SNI)] = r
	}

	prev := t.routes.Swap(&m)
	t.version.Store(&version)
	t.count.Store(int64(len(routes)))
	t.quarantined.Store(quarantined)

	// Notify after the swap: a connection that registers after the hook
	// ran looks the route up again and already sees the quarantine.
	if fn := t.onQuarantine.Load(); fn != nil && *fn != nil && quarantined > 0 {
		for host, r := range m {
			if !r.Quarantined() {
				continue
			}
			if old, ok := (*prev)[host]; ok && !old.Quarantined() {
				(*fn)(host)
			}
		}
	}
	if fn := t.onRetired.Load(); fn != nil && *fn != nil {
		for host, old := range *prev {
			cur, ok := m[host]
			if !ok || cur.Target() != old.Target() {
				(*fn)(old)
			}
		}
	}
	return true
}

// Snapshot returns a copy of the current routes (for diagnostics endpoints).
func (t *Table) Snapshot() []Route {
	m := t.routes.Load()
	if m == nil {
		return nil
	}
	out := make([]Route, 0, len(*m))
	for _, r := range *m {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].SNI < out[j].SNI })
	return out
}

// Version returns the current routing table version (ETag).
func (t *Table) Version() string {
	v := t.version.Load()
	if v == nil {
		return ""
	}
	return *v
}

// Count returns the number of routes in the table.
func (t *Table) Count() int {
	return int(t.count.Load())
}

// QuarantinedCount returns the number of quarantined route entries in the
// table (counted like Count, before duplicate SNIs collapse).
func (t *Table) QuarantinedCount() int {
	return int(t.quarantined.Load())
}

// ComputeVersion computes a deterministic version string from a set of routes.
func ComputeVersion(routes []Route) string {
	sorted := make([]Route, len(routes))
	copy(sorted, routes)
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].SNI < sorted[j].SNI
	})

	h := sha256.New()
	for _, r := range sorted {
		fmt.Fprintf(h, "%s\x00%s\x00%s", r.SNI, r.Upstream, string(r.AttestationPolicy))
		// Only a non-empty state enters the hash, so the version of a
		// feed that carries no state is unchanged.
		if r.State != "" {
			fmt.Fprintf(h, "\x00%s", r.State)
		}
		if r.Planned != nil {
			fmt.Fprintf(h, "\x00planned=%d", r.Planned.Until.Unix())
		}
		h.Write([]byte("\n"))
	}
	return fmt.Sprintf("sha256:%x", h.Sum(nil))
}
