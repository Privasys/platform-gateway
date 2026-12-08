package quarantine

import (
	"sync/atomic"
	"testing"
	"time"
)

// CutRetired closes what was opened for the retired target, and what was
// registered without one, and leaves the new target's traffic alone.
func TestCutRetired(t *testing.T) {
	tr := NewTracker()
	var old, fresh, unknown, otherHost atomic.Int32
	tr.TrackTarget("App.Example.org", "old-target", KindSplice, func() { old.Add(1) })
	tr.TrackTarget("app.example.org", "old-target", KindHTTP, func() { old.Add(1) })
	releaseFresh := tr.TrackTarget("app.example.org", "new-target", KindSplice, func() { fresh.Add(1) })
	tr.Track("app.example.org", KindWebSocket, func() { unknown.Add(1) })
	tr.TrackTarget("other.example.org", "old-target", KindSplice, func() { otherHost.Add(1) })

	if n := tr.CutRetired("APP.example.org", "old-target"); n != 3 {
		t.Fatalf("cut %d, want 3 (two of the old target, one without a target)", n)
	}
	deadline := time.Now().Add(2 * time.Second)
	for (old.Load() != 2 || unknown.Load() != 1) && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if old.Load() != 2 || unknown.Load() != 1 {
		t.Fatalf("closed: old %d, without target %d", old.Load(), unknown.Load())
	}
	if fresh.Load() != 0 || otherHost.Load() != 0 {
		t.Fatalf("closed traffic that should stay: new target %d, other host %d", fresh.Load(), otherHost.Load())
	}
	if tr.Open("app.example.org") != 1 || tr.Open("other.example.org") != 1 {
		t.Fatalf("left open: %d and %d, want 1 and 1", tr.Open("app.example.org"), tr.Open("other.example.org"))
	}
	// A second cut finds nothing, and releasing after a cut is harmless.
	if n := tr.CutRetired("app.example.org", "old-target"); n != 0 {
		t.Fatalf("second cut closed %d", n)
	}
	releaseFresh()
	if tr.Open("app.example.org") != 0 {
		t.Fatal("release left an entry")
	}
	var nilTracker *Tracker
	if nilTracker.CutRetired("x", "y") != 0 {
		t.Fatal("a nil tracker cut something")
	}
}
