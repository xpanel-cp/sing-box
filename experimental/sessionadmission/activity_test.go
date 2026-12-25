package sessionadmission

import (
	"context"
	"sync"
	"testing"
)

func TestActivityTouchIsReadAndCleared(t *testing.T) {
	a := NewActivity()
	if a.TakeActive() {
		t.Fatal("a fresh Activity has moved no data")
	}
	a.Touch()
	a.Touch()
	if !a.TakeActive() {
		t.Fatal("Touch must be reported")
	}
	if a.TakeActive() {
		t.Fatal("TakeActive must clear the mark")
	}
}

func TestActivityEvictClosesOnce(t *testing.T) {
	a := NewActivity()
	closes := 0
	a.OnEvict(func() { closes++ })
	a.Evict()
	a.Evict()
	if closes != 1 {
		t.Fatalf("closer ran %d times, want 1", closes)
	}
}

// An eviction that lands before the router registered its closer still closes
// the connection, at registration.
func TestActivityEvictBeforeRegistration(t *testing.T) {
	a := NewActivity()
	a.Evict()
	closes := 0
	a.OnEvict(func() { closes++ })
	if closes != 1 {
		t.Fatalf("closer ran %d times, want 1", closes)
	}
}

// A connection that closed on its own (release → Detach) is never closed again
// by a late eviction.
func TestActivityDetachStopsEviction(t *testing.T) {
	a := NewActivity()
	closes := 0
	a.OnEvict(func() { closes++ })
	a.Detach()
	a.Evict()
	a.OnEvict(func() { closes++ })
	if closes != 0 {
		t.Fatalf("closer ran %d times after Detach, want 0", closes)
	}
}

func TestActivityConcurrentTouchAndTake(t *testing.T) {
	a := NewActivity()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 1000; j++ {
				a.Touch()
			}
		}()
	}
	wg.Wait()
	if !a.TakeActive() {
		t.Fatal("concurrent touches must be reported")
	}
}

// trackingStore is a SessionStore that also implements ActivityStore and
// records which of the two acquire paths the Gate used.
type trackingStore struct {
	plain, tracked int
	activity       *Activity
}

func (s *trackingStore) Acquire(context.Context, string, string, int) (func(), bool, error) {
	s.plain++
	return func() {}, true, nil
}

func (s *trackingStore) AcquireWithActivity(context.Context, string, string, int) (func(), *Activity, bool, error) {
	s.tracked++
	s.activity = NewActivity()
	return func() {}, s.activity, true, nil
}

func (s *trackingStore) Snapshot(context.Context) map[string]int        { return nil }
func (s *trackingStore) GetUserDeviceCount(context.Context, string) int { return 0 }
func (s *trackingStore) GetUserSessions(context.Context, string) UserSessions {
	return UserSessions{}
}

var _ ActivityStore = (*trackingStore)(nil)

// Admit never asks for tracking — a caller that does not wire the Activity to
// the connection must not get a lease the manager could judge idle.
func TestGateAdmitNeverTracks(t *testing.T) {
	store := &trackingStore{}
	g := NewGate(stubFP{ok: true, key: "198.51.100.1"}, store, fixedLimit(1), FailClose)
	_, res := g.Admit(context.Background(), srcFrom("u", "198.51.100.1"))
	if !res.Admit || store.plain != 1 || store.tracked != 0 {
		t.Fatalf("Admit: admit=%v plain=%d tracked=%d, want plain acquire only", res.Admit, store.plain, store.tracked)
	}
}

func TestGateAdmitTrackedUsesActivityStore(t *testing.T) {
	store := &trackingStore{}
	g := NewGate(stubFP{ok: true, key: "198.51.100.1"}, store, fixedLimit(1), FailClose)
	_, activity, res := g.AdmitTracked(context.Background(), srcFrom("u", "198.51.100.1"))
	if !res.Admit || res.Reason != ReasonAdmitted {
		t.Fatalf("AdmitTracked: %+v", res)
	}
	if store.tracked != 1 || store.plain != 0 || activity == nil || activity != store.activity {
		t.Fatalf("tracked=%d plain=%d activity=%v, want the store's Activity", store.tracked, store.plain, activity)
	}
}

// With a store that cannot track (MemoryStore), AdmitTracked is Admit.
func TestGateAdmitTrackedFallsBackWithoutActivityStore(t *testing.T) {
	g := NewGate(stubFP{ok: true, key: "198.51.100.1"}, NewMemoryStore(0), fixedLimit(1), FailClose)
	_, activity, res := g.AdmitTracked(context.Background(), srcFrom("u", "198.51.100.1"))
	if !res.Admit || activity != nil {
		t.Fatalf("admit=%v activity=%v, want admitted with no Activity", res.Admit, activity)
	}
}

// Nothing acquired, nothing to track.
func TestGateAdmitTrackedNoActivityWithoutAcquire(t *testing.T) {
	store := &trackingStore{}
	cases := map[string]*Gate{
		"unlimited": NewGate(stubFP{ok: true, key: "k"}, store, fixedLimit(0), FailClose),
		"unknown":   NewGate(stubFP{ok: false}, store, fixedLimit(1), FailOpen),
	}
	for name, g := range cases {
		_, activity, res := g.AdmitTracked(context.Background(), srcFrom("u", "198.51.100.1"))
		if !res.Admit || activity != nil {
			t.Fatalf("%s: admit=%v activity=%v", name, res.Admit, activity)
		}
	}
	if store.tracked != 0 || store.plain != 0 {
		t.Fatalf("no acquire expected, got plain=%d tracked=%d", store.plain, store.tracked)
	}
	_, activity, res := cases["unlimited"].AdmitTracked(context.Background(), srcFrom("", "198.51.100.1"))
	if !res.Admit || activity != nil {
		t.Fatal("anonymous inbound: admitted with no Activity")
	}
}
