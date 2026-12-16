package routetable

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestLookup(t *testing.T) {
	table := New()

	routes := []Route{
		{SNI: "app1.apps.privasys.org", Upstream: "141.94.219.130:8445"},
		{SNI: "app2.apps.privasys.org", Upstream: "198.244.201.58:8445"},
	}
	table.Update(routes, "v1")

	upstream, ok := table.LookupUpstream("app1.apps.privasys.org")
	if !ok {
		t.Fatal("expected route for app1")
	}
	if upstream != "141.94.219.130:8445" {
		t.Errorf("got %q, want 141.94.219.130:8445", upstream)
	}

	_, ok = table.LookupUpstream("unknown.apps.privasys.org")
	if ok {
		t.Fatal("expected no route for unknown app")
	}
}

func TestUpdateReturnsChanged(t *testing.T) {
	table := New()

	routes := []Route{{SNI: "a.example.com", Upstream: "1.2.3.4:443"}}
	if !table.Update(routes, "v1") {
		t.Fatal("first update should report changed")
	}
	if table.Update(routes, "v1") {
		t.Fatal("same version should report unchanged")
	}
	if !table.Update(routes, "v2") {
		t.Fatal("new version should report changed")
	}
}

func TestCount(t *testing.T) {
	table := New()
	if table.Count() != 0 {
		t.Fatalf("empty table count = %d", table.Count())
	}

	table.Update([]Route{
		{SNI: "a", Upstream: "1"},
		{SNI: "b", Upstream: "2"},
		{SNI: "c", Upstream: "3"},
	}, "v1")

	if table.Count() != 3 {
		t.Fatalf("count = %d, want 3", table.Count())
	}
}

func TestComputeVersion(t *testing.T) {
	a := []Route{{SNI: "b", Upstream: "2"}, {SNI: "a", Upstream: "1"}}
	b := []Route{{SNI: "a", Upstream: "1"}, {SNI: "b", Upstream: "2"}}

	va := ComputeVersion(a)
	vb := ComputeVersion(b)
	if va != vb {
		t.Errorf("order shouldn't matter: %q != %q", va, vb)
	}
}

// TestUpdateLastWriteWins covers the duplicate-SNI tolerance case: when the
// management-service emits the same SNI twice (legacy apps row + an
// app_deployments row), the second entry overwrites the first. Both rows
// must point at the same upstream for this to be safe; mgmt-service is
// responsible for not emitting conflicting upstreams.
func TestUpdateLastWriteWins(t *testing.T) {
	table := New()
	table.Update([]Route{
		{SNI: "app.example.com", Upstream: "10.0.0.1:443"},
		{SNI: "app.example.com", Upstream: "10.0.0.1:443"},
	}, "v1")
	r, ok := table.Lookup("app.example.com")
	if !ok {
		t.Fatal("expected route for app.example.com")
	}
	if r.Upstream != "10.0.0.1:443" {
		t.Errorf("upstream = %q, want 10.0.0.1:443", r.Upstream)
	}
}

// TestLookupCaseInsensitive ensures SNI lookup is ASCII case-insensitive
// (RFC 6066). Routes registered with mixed-case SNI (e.g. mgmt-service
// emits "DEV---eu-paris-1-mgr.apps-test.privasys.org" with uppercase env
// name) must be reachable when the TLS client lowercases the SNI before
// sending it (rustls, Go crypto/tls, browsers all do this).
func TestLookupCaseInsensitive(t *testing.T) {
	table := New()
	table.Update([]Route{
		{SNI: "DEV---eu-paris-1-mgr.apps-test.privasys.org", Upstream: "141.94.219.130:8446"},
	}, "v1")

	for _, q := range []string{
		"DEV---eu-paris-1-mgr.apps-test.privasys.org",
		"dev---eu-paris-1-mgr.apps-test.privasys.org",
		"Dev---Eu-Paris-1-Mgr.Apps-Test.Privasys.Org",
	} {
		r, ok := table.Lookup(q)
		if !ok {
			t.Errorf("Lookup(%q): no route", q)
			continue
		}
		if r.Upstream != "141.94.219.130:8446" {
			t.Errorf("Lookup(%q): upstream = %q", q, r.Upstream)
		}
	}
}

// TestRouteStateParsing covers the optional "state" field of the route
// feed: absent means active, "quarantined" marks the route, and an unknown
// value is treated as active.
func TestRouteStateParsing(t *testing.T) {
	var routes []Route
	feed := `[
		{"sni": "a.apps.privasys.org", "upstream": "10.0.0.1:443"},
		{"sni": "b.apps.privasys.org", "upstream": "10.0.0.2:443", "state": "quarantined"},
		{"sni": "c.apps.privasys.org", "upstream": "10.0.0.3:443", "state": "something-new"}
	]`
	if err := json.Unmarshal([]byte(feed), &routes); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	table := New()
	table.Update(routes, "v1")

	for sni, want := range map[string]bool{
		"a.apps.privasys.org": false,
		"b.apps.privasys.org": true,
		"c.apps.privasys.org": false,
	} {
		r, ok := table.Lookup(sni)
		if !ok {
			t.Fatalf("Lookup(%q): no route", sni)
		}
		if r.Quarantined() != want {
			t.Errorf("Lookup(%q).Quarantined() = %v, want %v", sni, r.Quarantined(), want)
		}
	}
	if got := table.QuarantinedCount(); got != 1 {
		t.Errorf("QuarantinedCount() = %d, want 1", got)
	}

	// An active route marshals without the field, so the shape of a
	// feed without quarantines is unchanged.
	out, err := json.Marshal(routes[0])
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if strings.Contains(string(out), "state") {
		t.Errorf("active route marshals a state: %s", out)
	}
}

// TestRouteStateRelease checks that a route whose state disappears from
// the feed is served as active again after the next update.
func TestRouteStateRelease(t *testing.T) {
	table := New()
	table.Update([]Route{{SNI: "a", Upstream: "1", State: StateQuarantined}}, "v1")
	if r, _ := table.Lookup("a"); !r.Quarantined() {
		t.Fatal("route should be quarantined")
	}
	table.Update([]Route{{SNI: "a", Upstream: "1"}}, "v2")
	if r, _ := table.Lookup("a"); r.Quarantined() {
		t.Fatal("route should be active after release")
	}
	if got := table.QuarantinedCount(); got != 0 {
		t.Errorf("QuarantinedCount() = %d, want 0", got)
	}
}

// TestComputeVersionState checks that the state moves the computed version.
func TestComputeVersionState(t *testing.T) {
	active := []Route{{SNI: "a", Upstream: "1"}}
	quarantined := []Route{{SNI: "a", Upstream: "1", State: StateQuarantined}}
	if ComputeVersion(active) == ComputeVersion(quarantined) {
		t.Error("quarantine should change the version")
	}
}

// TestComputeVersionCoversEveryField changes one field of a route at a time,
// every field the feed carries, and checks that each change moves the version.
// A field added to Route later is covered without being listed in
// ComputeVersion; add it here too.
func TestComputeVersionCoversEveryField(t *testing.T) {
	until := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	base := Route{
		SNI: "app.adopter.example", Upstream: "10.0.0.1:443",
		AttestationPolicy: json.RawMessage(`{"expected_oids":{"1.2":"aa"}}`),
		Canonical:         "app.apps.privasys.org",
		Planned:           &PlannedWork{Until: until, App: "App", StatusURL: "https://status.example"},
		Maintenance:       &Maintenance{Until: until, App: "App", Message: "back soon"},
	}
	v0 := ComputeVersion([]Route{base})
	changes := map[string]func(r *Route){
		"sni":                func(r *Route) { r.SNI = "other.adopter.example" },
		"upstream":           func(r *Route) { r.Upstream = "10.0.0.2:443" },
		"policy":             func(r *Route) { r.AttestationPolicy = json.RawMessage(`{"expected_oids":{"1.2":"bb"}}`) },
		"policy bytes only":  func(r *Route) { r.AttestationPolicy = json.RawMessage(`{"expected_oids": {"1.2":"aa"}}`) },
		"state":              func(r *Route) { r.State = StateMaintenance },
		"canonical":          func(r *Route) { r.Canonical = "other.apps.privasys.org" },
		"mode":               func(r *Route) { r.Mode = ModeDirect },
		"proxy_protocol":     func(r *Route) { r.ProxyProtocol = true },
		"planned until":      func(r *Route) { p := *r.Planned; p.Until = until.Add(time.Hour); r.Planned = &p },
		"planned app":        func(r *Route) { p := *r.Planned; p.App = "Other"; r.Planned = &p },
		"planned status_url": func(r *Route) { p := *r.Planned; p.StatusURL = "https://other.example"; r.Planned = &p },
		"planned removed":    func(r *Route) { r.Planned = nil },
		"maintenance until":  func(r *Route) { m := *r.Maintenance; m.Until = until.Add(time.Minute); r.Maintenance = &m },
		"maintenance app":    func(r *Route) { m := *r.Maintenance; m.App = "Other"; r.Maintenance = &m },
		"maintenance text":   func(r *Route) { m := *r.Maintenance; m.Message = "later"; r.Maintenance = &m },
	}
	for name, change := range changes {
		r := base
		change(&r)
		if ComputeVersion([]Route{r}) == v0 {
			t.Errorf("changing %s does not move the version", name)
		}
	}
	// Routes reordered, the same set: the same version.
	a, b := Route{SNI: "a", Upstream: "10.0.0.1:1"}, Route{SNI: "b", Upstream: "10.0.0.1:2"}
	if ComputeVersion([]Route{a, b}) != ComputeVersion([]Route{b, a}) {
		t.Error("the version depends on the order of distinct hosts")
	}
}

// TestCanonicalOnlyChangeInstallsAndCuts is the 12-16 case: an adopter alias
// whose canonical app changes and nothing else. The new route must be
// installed and the old one retired (its connections cut), whether the server
// sends a version that did not move, or no version at all.
func TestCanonicalOnlyChangeInstallsAndCuts(t *testing.T) {
	for _, tc := range []struct {
		name    string
		version func([]Route) string
	}{
		{name: "server version unchanged", version: func([]Route) string { return "sha256:server" }},
		{name: "no server version", version: ComputeVersion},
	} {
		t.Run(tc.name, func(t *testing.T) {
			table := New()
			var retired []Route
			table.OnRetired(func(old Route) { retired = append(retired, old) })
			old := Route{SNI: "app.adopter.example", Upstream: "10.0.0.1:443", Canonical: "first.apps.privasys.org"}
			if !table.Update([]Route{old}, tc.version([]Route{old})) {
				t.Fatal("first update not applied")
			}
			moved := old
			moved.Canonical = "second.apps.privasys.org"
			if !table.Update([]Route{moved}, tc.version([]Route{moved})) {
				t.Fatal("a canonical-only change was skipped")
			}
			if got, _ := table.Lookup("app.adopter.example"); got.Canonical != "second.apps.privasys.org" {
				t.Fatalf("route in place has canonical %q, want the new one", got.Canonical)
			}
			if len(retired) != 1 || retired[0].Canonical != "first.apps.privasys.org" {
				t.Fatalf("retired = %+v, want the old route once", retired)
			}
			if !table.Superseded(old) {
				t.Error("a connection opened for the old canonical is not superseded")
			}
			// The same answer again changes nothing.
			if table.Update([]Route{moved}, tc.version([]Route{moved})) {
				t.Error("an unchanged answer was applied again")
			}
			if len(retired) != 1 {
				t.Errorf("retired again: %+v", retired)
			}
		})
	}
}

// TestOnQuarantine checks that the hook fires once per host newly marked
// quarantined, after the swap, and not for hosts already quarantined, new
// hosts or releases.
func TestOnQuarantine(t *testing.T) {
	table := New()
	var fired []string
	table.OnQuarantine(func(host string) {
		if r, _ := table.Lookup(host); !r.Quarantined() {
			t.Errorf("hook for %q ran before the swap", host)
		}
		fired = append(fired, host)
	})

	table.Update([]Route{
		{SNI: "A.example.com", Upstream: "1"},
		{SNI: "b.example.com", Upstream: "2"},
	}, "v1")
	table.Update([]Route{
		{SNI: "A.example.com", Upstream: "1", State: StateQuarantined},
		{SNI: "b.example.com", Upstream: "2"},
		{SNI: "new.example.com", Upstream: "3", State: StateQuarantined},
	}, "v2")
	if len(fired) != 1 || fired[0] != "a.example.com" {
		t.Fatalf("fired = %v, want [a.example.com]", fired)
	}

	// Still quarantined, then released: no new calls.
	table.Update([]Route{{SNI: "a.example.com", Upstream: "1", State: StateQuarantined}}, "v3")
	table.Update([]Route{{SNI: "a.example.com", Upstream: "1"}}, "v4")
	if len(fired) != 1 {
		t.Fatalf("fired = %v, want a single call", fired)
	}
}

// TestOnRetired checks that the hook fires, after the swap, with the OLD
// route of every host that left the table, moved upstream or changed policy,
// and not for a state change, a new host or an unchanged one.
func TestOnRetired(t *testing.T) {
	table := New()
	table.SetRemovalGrace(0) // a host that leaves is retired at once; the grace period has its own test
	var fired []Route
	table.OnRetired(func(old Route) {
		if r, ok := table.Lookup(old.SNI); ok && r.Target() == old.Target() {
			t.Errorf("hook for %q ran before the swap", old.SNI)
		}
		fired = append(fired, old)
	})

	table.Update([]Route{
		{SNI: "gone.example.com", Upstream: "1"},
		{SNI: "moved.example.com", Upstream: "2"},
		{SNI: "alias.example.com", Upstream: "3", Canonical: "x.apps.example.com"},
		{SNI: "policy.example.com", Upstream: "4"},
		{SNI: "same.example.com", Upstream: "5"},
		{SNI: "state.example.com", Upstream: "7"},
	}, "v1")
	table.Update([]Route{
		{SNI: "moved.example.com", Upstream: "2b"},
		{SNI: "alias.example.com", Upstream: "3", Canonical: "y.apps.example.com"},
		{SNI: "policy.example.com", Upstream: "4", AttestationPolicy: []byte(`{"expected_oids":{"1.2.3":"aa"}}`)},
		{SNI: "same.example.com", Upstream: "5"},
		{SNI: "state.example.com", Upstream: "7", State: StateQuarantined},
		{SNI: "new.example.com", Upstream: "6"},
	}, "v2")

	got := map[string]string{}
	for _, r := range fired {
		got[r.SNI] = r.Upstream + "|" + r.UpstreamName()
	}
	want := map[string]string{
		"gone.example.com":   "1|gone.example.com",
		"moved.example.com":  "2|moved.example.com",
		"alias.example.com":  "3|x.apps.example.com",
		"policy.example.com": "4|policy.example.com",
	}
	if len(got) != len(want) {
		t.Fatalf("fired = %v, want %v", got, want)
	}
	for sni, w := range want {
		if got[sni] != w {
			t.Errorf("fired[%q] = %q, want %q", sni, got[sni], w)
		}
	}
}

// A PROXY-protocol change retires the route, so cached connections built for
// the old setting are dropped.
func TestProxyProtocolChangeRetiresTheRoute(t *testing.T) {
	table := New()
	var retired []Route
	table.OnRetired(func(old Route) { retired = append(retired, old) })
	r := Route{SNI: "app.adopter.example", Upstream: "10.0.0.1:443", Canonical: "app.apps.privasys.org", Mode: ModeDirect}
	table.Update([]Route{r}, "v1")
	r.ProxyProtocol = true
	table.Update([]Route{r}, "v2")
	if len(retired) != 1 || retired[0].ProxyProtocol {
		t.Fatalf("retired = %+v, want the old route without proxy_protocol", retired)
	}
}

// A host that drops out of the feed and comes back with the same target is
// not retired: its users' connections stay. One that stays away for the grace
// period is retired once, by Sweep. One that comes back somewhere else is
// retired at once.
func TestRemovalGrace(t *testing.T) {
	table := New()
	now := time.Unix(1_800_000_000, 0)
	table.now = func() time.Time { return now }
	var fired []string
	table.OnRetired(func(old Route) { fired = append(fired, old.SNI+"@"+old.Upstream) })

	blink := Route{SNI: "blink.example.com", Upstream: "1"}
	gone := Route{SNI: "gone.example.com", Upstream: "2"}
	moves := Route{SNI: "moves.example.com", Upstream: "3"}
	stays := Route{SNI: "stays.example.com", Upstream: "4"}
	table.Update([]Route{blink, gone, moves, stays}, "v1")

	// Three hosts drop out of one answer.
	table.Update([]Route{stays}, "v2")
	table.Sweep()
	if len(fired) != 0 {
		t.Fatalf("retired on the first answer without them: %v", fired)
	}
	for _, r := range []Route{blink, gone, moves} {
		if _, ok := table.Lookup(r.SNI); ok {
			t.Fatalf("%s still has a route for new connections", r.SNI)
		}
		if table.Superseded(r) {
			t.Fatalf("%s: an open connection is told to stop within the grace period", r.SNI)
		}
	}
	// A connection opened for another target of an absent host does stop.
	if !table.Superseded(Route{SNI: blink.SNI, Upstream: "elsewhere"}) {
		t.Fatal("a connection for another target of an absent host is not told to stop")
	}

	// Five seconds later one is back where it was, one is back elsewhere.
	now = now.Add(5 * time.Second)
	moved := moves
	moved.Upstream = "3b"
	table.Update([]Route{stays, blink, moved}, "v3")
	table.Sweep()
	if len(fired) != 1 || fired[0] != "moves.example.com@3" {
		t.Fatalf("after the return: retired %v, want only moves.example.com@3", fired)
	}
	if table.Superseded(blink) || !table.Superseded(moves) || table.Superseded(moved) {
		t.Fatalf("superseded: blink %t (want false), old moves %t (want true), new moves %t (want false)",
			table.Superseded(blink), table.Superseded(moves), table.Superseded(moved))
	}

	// The third stays away. Syncs that change nothing only sweep.
	now = now.Add(RemovalGrace - 6*time.Second)
	table.Sweep()
	if len(fired) != 1 || table.Superseded(gone) {
		t.Fatalf("one second before the grace period ends: retired %v, superseded %t", fired, table.Superseded(gone))
	}
	now = now.Add(time.Second)
	table.Sweep()
	if len(fired) != 2 || fired[1] != "gone.example.com@2" {
		t.Fatalf("at the end of the grace period: retired %v, want gone.example.com@2 added", fired)
	}
	if !table.Superseded(gone) {
		t.Fatal("a host retired after the grace period is not superseded")
	}
	// Retired once.
	now = now.Add(time.Hour)
	table.Sweep()
	if len(fired) != 2 {
		t.Fatalf("retired again later: %v", fired)
	}

	// A blink that repeats starts a new grace period each time it leaves.
	table.Update([]Route{stays, moved}, "v4")
	now = now.Add(RemovalGrace - time.Second)
	table.Update([]Route{stays, moved, blink}, "v5")
	table.Update([]Route{stays, moved}, "v6")
	now = now.Add(RemovalGrace - time.Second)
	table.Sweep()
	if len(fired) != 2 {
		t.Fatalf("a second blink was counted from the first: %v", fired)
	}
}

// A route is in maintenance only with the state, a notice, an end in the
// future and within the cap, and never on a directly served name. Entering or
// leaving maintenance is not a change of target: it closes no connection.
func TestMaintenanceNow(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	notice := func(d time.Duration) *Maintenance {
		return &Maintenance{Until: now.Add(d), App: "Shop", Message: "back soon"}
	}
	base := Route{SNI: "shop.apps.example.com", Upstream: "1"}
	for name, tc := range map[string]struct {
		route Route
		want  bool
	}{
		"in maintenance":              {Route{SNI: base.SNI, Upstream: "1", State: StateMaintenance, Maintenance: notice(10 * time.Minute)}, true},
		"at the cap":                  {Route{SNI: base.SNI, Upstream: "1", State: StateMaintenance, Maintenance: notice(MaintenanceCap)}, true},
		"beyond the cap":              {Route{SNI: base.SNI, Upstream: "1", State: StateMaintenance, Maintenance: notice(MaintenanceCap + time.Second)}, false},
		"ended":                       {Route{SNI: base.SNI, Upstream: "1", State: StateMaintenance, Maintenance: notice(0)}, false},
		"state without a notice":      {Route{SNI: base.SNI, Upstream: "1", State: StateMaintenance}, false},
		"notice without the state":    {Route{SNI: base.SNI, Upstream: "1", Maintenance: notice(10 * time.Minute)}, false},
		"quarantined with a notice":   {Route{SNI: base.SNI, Upstream: "1", State: StateQuarantined, Maintenance: notice(10 * time.Minute)}, false},
		"directly served name":        {Route{SNI: "shop.example.com", Upstream: "1", Canonical: base.SNI, Mode: ModeDirect, State: StateMaintenance, Maintenance: notice(10 * time.Minute)}, false},
		"direct, certificate pending": {Route{SNI: "shop.example.com", Upstream: "1", Canonical: base.SNI, Mode: ModeDirectPending, State: StateMaintenance, Maintenance: notice(10 * time.Minute)}, false},
	} {
		if got := tc.route.MaintenanceNow(now) != nil; got != tc.want {
			t.Errorf("%s: in maintenance = %t, want %t", name, got, tc.want)
		}
	}

	inMaintenance := base
	inMaintenance.State, inMaintenance.Maintenance = StateMaintenance, notice(10*time.Minute)
	if inMaintenance.Target() != base.Target() {
		t.Error("maintenance changes the route's target: it would close the open connections")
	}
	other := inMaintenance
	other.Maintenance = &Maintenance{Until: now.Add(10 * time.Minute), App: "Shop", Message: "another text"}
	v := []string{ComputeVersion([]Route{base}), ComputeVersion([]Route{inMaintenance}), ComputeVersion([]Route{other})}
	if v[0] == v[1] || v[1] == v[2] {
		t.Errorf("the table version does not follow the maintenance state and its notice: %v", v)
	}

	table := New()
	fired := 0
	table.OnRetired(func(Route) { fired++ })
	table.Update([]Route{base}, "v1")
	table.Update([]Route{inMaintenance}, "v2")
	table.Update([]Route{base}, "v3")
	if fired != 0 {
		t.Errorf("entering and leaving maintenance retired %d routes", fired)
	}
}

// TestValidUpstream: an IP address with a port or a tunnel, nothing else.
func TestValidUpstream(t *testing.T) {
	for upstream, want := range map[string]bool{
		"10.0.0.1:443":         true,
		"[2001:db8::1]:8445":   true,
		"tunnel:enc-1":         true,
		"tunnel:":              false,
		"":                     false,
		"10.0.0.1":             false,
		"10.0.0.1:0":           false,
		"enclave.example:443":  false,
		"localhost:443":        false,
		"[fe80::1%eth0]:443":   false,
		"10.0.0.1:443/path":    false,
		"https://10.0.0.1:443": false,
	} {
		if got := ValidUpstream(upstream); got != want {
			t.Errorf("ValidUpstream(%q) = %v, want %v", upstream, got, want)
		}
	}
}
