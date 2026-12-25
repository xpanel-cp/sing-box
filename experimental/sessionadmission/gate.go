package sessionadmission

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/sagernet/sing-box/adapter"
)

// admissionTimeout is the admission budget enforced by the Gate itself (not the
// caller/router) so every backend — the local MemoryStore and any future remote
// store — behaves uniformly under a slow or unreachable store.
const admissionTimeout = 500 * time.Millisecond

// Gate is the admission core. It depends ONLY on the Fingerprinter,
// SessionStore, and LimitSource interfaces, never on a concrete store, so the
// identity scheme, storage backend, and failure policy never leak into the
// router call sites.
type Gate struct {
	fp          Fingerprinter
	store       SessionStore
	limits      LimitSource
	failureMode AdmissionFailureMode
}

// NewGate constructs a Gate. failureMode is normalized: any value other than
// FailClose ("reject") resolves to FailOpen ("allow"), preserving the safe
// fail-open default.
func NewGate(fp Fingerprinter, store SessionStore, limits LimitSource, failureMode AdmissionFailureMode) *Gate {
	if failureMode != FailClose {
		failureMode = FailOpen
	}
	return &Gate{
		fp:          fp,
		store:       store,
		limits:      limits,
		failureMode: failureMode,
	}
}

// Admit is called by the router before routing. It returns a release func to be
// chained onto the connection's onClose, plus an AdmissionResult carrying the
// admit decision and exactly one reason code.
//
// The Gate owns the admission deadline: it wraps the caller's ctx with a 500ms
// timeout and passes THAT to store.Acquire, so the router never has to set a
// timeout and every backend times out uniformly.
func (g *Gate) Admit(ctx context.Context, md adapter.InboundContext) (func(), AdmissionResult) {
	release, _, res := g.admit(ctx, md, false)
	return release, res
}

// AdmitTracked is Admit for a caller that will report the connection's
// traffic: when the store is an ActivityStore, the admitted slot comes with an
// Activity the caller MUST wire to the connection (Touch on every read and
// write, OnEvict to close it). With any other store, or when nothing was
// acquired (anonymous or unlimited user, rejection), the Activity is nil and
// the result is exactly Admit's.
func (g *Gate) AdmitTracked(ctx context.Context, md adapter.InboundContext) (func(), *Activity, AdmissionResult) {
	return g.admit(ctx, md, true)
}

func (g *Gate) admit(ctx context.Context, md adapter.InboundContext, track bool) (func(), *Activity, AdmissionResult) {
	// Empty / whitespace-only user: anonymous inbound, no enforcement.
	if strings.TrimSpace(md.User) == "" {
		return noopRelease, nil, AdmissionResult{Admit: true, Reason: ReasonUnlimited}
	}
	// Address allowlist, BEFORE the unlimited-user shortcut below.
	//
	// The order matters: a user with no device limit returns immediately from
	// that shortcut, so checking the allowlist after it would let exactly the
	// accounts with an unlimited device count ignore their address restriction —
	// the opposite of what an operator who set both would expect.
	//
	// This is a definite rejection regardless of the failure mode: the config
	// says which addresses are permitted, so this is knowledge, not uncertainty.
	if allower, ok := g.limits.(IPAllowSource); ok {
		if !allower.IPAllowed(md.User, md.Source.Addr) {
			return noopRelease, nil, AdmissionResult{Admit: false, Reason: ReasonIPNotAllowed}
		}
	}

	// Unlimited user (limit <= 0): no-op, no Acquire call.
	limit := g.limits.Limit(md.User)
	if limit <= 0 {
		return noopRelease, nil, AdmissionResult{Admit: true, Reason: ReasonUnlimited}
	}

	device, identified := g.fp.Identify(md)
	if !identified {
		// Cannot identify the device: apply the failure mode, tagged UNKNOWN_DEVICE.
		return noopRelease, nil, AdmissionResult{Admit: g.onUncertain(), Reason: ReasonUnknownDevice}
	}

	// Gate-enforced admission deadline: derived from the caller's ctx so a remote
	// store honors cancellation/tracing, but capped at 500ms uniformly here.
	actx, cancel := context.WithTimeout(ctx, admissionTimeout)
	defer cancel()

	var (
		release  func()
		activity *Activity
		ok       bool
		err      error
	)
	if tracking, canTrack := g.store.(ActivityStore); track && canTrack {
		release, activity, ok, err = tracking.AcquireWithActivity(actx, md.User, device, limit)
	} else {
		release, ok, err = g.store.Acquire(actx, md.User, device, limit)
	}
	if err != nil {
		// Store error or timeout (e.g. a remote agent unreachable/slow). Apply the
		// failure mode; no tracked count changed. A store that refused the node's
		// CREDENTIAL is reported separately: it is not a timeout, it needs an
		// operator to fix a secret rather than a network, and collapsing the two
		// left a node refusing every user with nothing in the log to say why.
		return noopRelease, nil, AdmissionResult{Admit: g.onUncertain(), Reason: classifyStoreError(err)}
	}
	if !ok {
		// Definite at-limit decision: reject regardless of failure mode.
		return noopRelease, nil, AdmissionResult{Admit: false, Reason: ReasonDeviceLimit}
	}
	return release, activity, AdmissionResult{Admit: true, Reason: ReasonAdmitted}
}

// onUncertain returns the admit decision dictated by the configured failure
// mode: FailOpen ("allow") admits, FailClose ("reject") rejects.
func (g *Gate) onUncertain() bool {
	return g.failureMode != FailClose
}

// classifyStoreError maps an Acquire error onto the reason reported for it.
// Everything is a STORE_TIMEOUT except an error the store itself tags as a
// refused credential, which keeps the admit/reject outcome unchanged (both are
// uncertain outcomes resolved by the failure mode) while telling the operator
// which of the two problems they actually have.
func classifyStoreError(err error) AdmissionReason {
	var authErr StoreAuthError
	if errors.As(err, &authErr) && authErr.StoreUnauthenticated() {
		return ReasonStoreUnauthenticated
	}
	return ReasonStoreTimeout
}
