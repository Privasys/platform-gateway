package quarantine

import (
	"log"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

// Kinds of open traffic a Tracker cuts, used as the "mode" label of
// gateway_quarantine_cuts_total.
const (
	KindSplice    = "splice"    // spliced RA-TLS connection
	KindHTTP      = "http"      // in-flight terminated request (streamed responses)
	KindWebSocket = "websocket" // WebSocket tunnelled through the reverse proxy
	KindSealedWS  = "sealed_ws" // sealed WebSocket stream on the enclave mux
)

var cuts = promauto.NewCounterVec(prometheus.CounterOpts{
	Name: "gateway_quarantine_cuts_total",
	Help: "Open connections and streams closed because their route became quarantined, by host and kind",
}, []string{"host", "mode"})

// Tracker keeps the open traffic of every hostname so it can be cut the
// moment the host's route turns quarantined. Refusing new connections is
// not enough: RA-TLS SDKs and sealed WebSockets hold long-lived
// connections that would otherwise keep reaching the enclave.
//
// A nil *Tracker is valid and tracks nothing.
//
// Callers must check the route again after Track returns: CutHost runs
// after the table swap, so a connection registered after the cut sees the
// quarantined route on that check, and one registered before is cut.
type Tracker struct {
	mu    sync.Mutex
	next  uint64
	hosts map[string]map[uint64]tracked
}

type tracked struct {
	// target is the route target the traffic was opened for (Route.Target),
	// or "" when the caller did not say.
	target string
	kind  string
	close func()
}

// NewTracker returns an empty tracker.
func NewTracker() *Tracker {
	return &Tracker{hosts: make(map[string]map[uint64]tracked)}
}

// Track registers open traffic of the given kind for host. closeFn must
// tear it down and may block for a moment (it runs on its own goroutine; a
// cut waits for it, up to cutWait). The returned release removes the entry
// and must be called when the traffic ends.
func (t *Tracker) Track(host, kind string, closeFn func()) (release func()) {
	return t.TrackTarget(host, "", kind, closeFn)
}

// TrackTarget is Track for traffic opened for one route target
// (routetable.Route.Target), so that CutRetired closes it when the host's
// route moves to another target and leaves traffic of the new target alone.
//
// Callers must compare the live route's target with theirs after TrackTarget
// returns: CutRetired runs after the table swap, so traffic registered after
// the cut sees the new route on that check, and traffic registered before is
// cut.
func (t *Tracker) TrackTarget(host, target, kind string, closeFn func()) (release func()) {
	if t == nil {
		return func() {}
	}
	host = strings.ToLower(host)
	t.mu.Lock()
	t.next++
	id := t.next
	m := t.hosts[host]
	if m == nil {
		m = make(map[uint64]tracked)
		t.hosts[host] = m
	}
	m[id] = tracked{target: target, kind: kind, close: closeFn}
	t.mu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			t.mu.Lock()
			defer t.mu.Unlock()
			if m := t.hosts[host]; m != nil {
				delete(m, id)
				if len(m) == 0 {
					delete(t.hosts, host)
				}
			}
		})
	}
}

// Open returns the number of tracked entries for host.
func (t *Tracker) Open(host string) int {
	if t == nil {
		return 0
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.hosts[strings.ToLower(host)])
}

// cutWait bounds how long a cut waits for the close functions. Closing a
// socket returns at once; a close that says goodbye first (a sealed stream)
// may take longer, and must not hold up the route table beyond this.
const cutWait = 2 * time.Second

// closeAll runs the close functions side by side and returns when all have
// returned, or after cutWait. A cut therefore returns with the traffic
// stopped: nothing more is forwarded once the caller carries on.
func closeAll(host string, entries []tracked) {
	if len(entries) == 0 {
		return
	}
	done := make(chan struct{})
	var wg sync.WaitGroup
	for _, e := range entries {
		wg.Add(1)
		go func(closeFn func()) {
			defer wg.Done()
			closeFn()
		}(e.close)
	}
	go func() {
		wg.Wait()
		close(done)
	}()
	timer := time.NewTimer(cutWait)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
		log.Printf("route %q: closing %d open took longer than %s; carrying on", host, len(entries), cutWait)
	}
}

// CutHost closes everything open to host and returns how many entries it
// cut. It returns once they are closed (see closeAll), so nothing is still
// being forwarded when the route table update carries on.
func (t *Tracker) CutHost(host string) int {
	if t == nil {
		return 0
	}
	host = strings.ToLower(host)
	t.mu.Lock()
	m := t.hosts[host]
	delete(t.hosts, host)
	t.mu.Unlock()

	byKind := make(map[string]int)
	entries := make([]tracked, 0, len(m))
	for _, e := range m {
		byKind[e.kind]++
		cuts.WithLabelValues(host, e.kind).Inc()
		entries = append(entries, e)
	}
	closeAll(host, entries)
	if len(m) > 0 {
		log.Printf("route %q quarantined: cut %d open (%v)", host, len(m), byKind)
	}
	return len(m)
}

var retiredCuts = promauto.NewCounterVec(prometheus.CounterOpts{
	Name: "gateway_retired_cuts_total",
	Help: "Open connections and streams closed because their host's route left the table or moved to another upstream, by host and kind",
}, []string{"host", "mode"})

// CutRetired closes what is open to host for the given route target, after
// the host's route left the table or moved to another target, and returns how
// many entries it cut. Traffic already opened for the new target stays.
// Traffic registered without a target is cut as well: when in doubt, a
// connection must not keep reaching the place a host has moved away from.
// It returns once they are closed, as CutHost does.
func (t *Tracker) CutRetired(host, target string) int {
	if t == nil {
		return 0
	}
	host = strings.ToLower(host)
	var cut []tracked
	t.mu.Lock()
	m := t.hosts[host]
	for id, e := range m {
		if e.target == target || e.target == "" {
			cut = append(cut, e)
			delete(m, id)
		}
	}
	if m != nil && len(m) == 0 {
		delete(t.hosts, host)
	}
	t.mu.Unlock()

	byKind := make(map[string]int)
	for _, e := range cut {
		byKind[e.kind]++
		retiredCuts.WithLabelValues(host, e.kind).Inc()
	}
	closeAll(host, cut)
	if len(cut) > 0 {
		log.Printf("route %q retired: cut %d open (%v)", host, len(cut), byKind)
	}
	return len(cut)
}
