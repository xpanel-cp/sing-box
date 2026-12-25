package sessionadmission

import (
	"context"
	"sync"
	"sync/atomic"
)

// Activity is the per-connection hook a tracking store hands back with an
// admitted slot. It carries two signals between the router and the store:
//
//   - traffic, router → store: the router wraps the connection so every read
//     or write calls Touch; the store collects and clears the mark on each
//     lease renewal and reports it to the manager.
//   - eviction, store → router: when the manager frees the slot because the
//     device sat idle while another device of the same user needed it, the
//     store calls Evict and the closer the router registered shuts the
//     connection.
//
// It exists for idle-device takeover (see the Session Manager's
// idle_takeover.go): a phone that changed networks leaves dead connections
// behind on its old address, and only the absence of traffic on them tells the
// manager that slot can go to the phone's new address.
type Activity struct {
	active atomic.Bool

	mu       sync.Mutex
	closer   func()
	evicted  bool
	detached bool
}

// NewActivity returns an Activity with no traffic recorded.
func NewActivity() *Activity { return new(Activity) }

// Touch records that the connection moved data. It is on the I/O hot path: one
// atomic load, plus a store only on the first touch of each renewal period.
func (a *Activity) Touch() {
	if !a.active.Load() {
		a.active.Store(true)
	}
}

// TakeActive reports whether the connection moved data since the previous call
// and clears the mark.
func (a *Activity) TakeActive() bool { return a.active.Swap(false) }

// OnEvict registers the function that closes the connection. If the slot was
// already evicted, fn runs at once.
func (a *Activity) OnEvict(fn func()) {
	a.mu.Lock()
	if a.detached {
		a.mu.Unlock()
		return
	}
	if a.evicted {
		a.detached = true
		a.mu.Unlock()
		fn()
		return
	}
	a.closer = fn
	a.mu.Unlock()
}

// Evict closes the connection through the registered closer, at most once. An
// Activity whose connection has already been released does nothing.
func (a *Activity) Evict() {
	a.mu.Lock()
	if a.evicted || a.detached {
		a.mu.Unlock()
		return
	}
	a.evicted = true
	fn := a.closer
	if fn != nil {
		a.closer = nil
		a.detached = true
	}
	a.mu.Unlock()
	if fn != nil {
		fn()
	}
}

// Detach drops the registered closer. The store calls it when the slot is
// released, so an eviction that arrives after the connection already closed on
// its own never touches it again.
func (a *Activity) Detach() {
	a.mu.Lock()
	a.closer = nil
	a.detached = true
	a.mu.Unlock()
}

// ActivityStore is implemented by a SessionStore that reports per-connection
// traffic to its backend and can evict an idle device's connections. It is a
// SEPARATE, optional interface: a store without it — MemoryStore — is used
// through Acquire exactly as before, and the Gate's Admit never calls this.
type ActivityStore interface {
	// AcquireWithActivity is Acquire for a connection whose traffic the caller
	// WILL report through the returned Activity. A caller that cannot wrap the
	// connection must use Acquire instead: a tracked connection that never
	// touches looks idle and can lose its slot.
	AcquireWithActivity(ctx context.Context, user, deviceKey string, limit int) (release func(), activity *Activity, ok bool, err error)
}
