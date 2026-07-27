package license

import "sync/atomic"

// Provider is a thread-safe accessor for the current license Status.
//
// It is the single shared object through which both the API handler
// and Pro-gated managers observe heartbeat-driven license downgrades.
// Pro managers call Provider.Current() at gate-time to decide whether
// to run the Pro path or fall back to a no-op / Community path.
//
// ENTITLEMENTS-4 introduces this interface so the heartbeat-downgrade
// signal propagates beyond pkg/api. Before ENTITLEMENTS-4 the heartbeat
// downgrade only updated apiHandler.licenseStatus, leaving managers in
// pkg/notify, pkg/audit, pkg/session etc. on the original (now-revoked)
// tier — see internal documentation §1.
type Provider interface {
	Current() Status
}

// AtomicProvider is the production Provider implementation. It uses
// sync/atomic.Value so reads from hot paths (proxy interceptor, AI
// scorer) are lock-free. Set is allowed from any goroutine; the
// heartbeat client is the canonical writer.
//
// Status is stored by value (the struct is copy-safe and immutable
// from the caller's perspective). atomic.Value's only requirement is
// that all Store calls use the same concrete type, which is enforced
// by the Set method's signature.
type AtomicProvider struct {
	val atomic.Value // always holds Status
}

// NewAtomicProvider returns an AtomicProvider seeded with initial.
// initial must be the result of validateLicense() at boot time —
// Provider does NOT validate the token itself.
func NewAtomicProvider(initial Status) *AtomicProvider {
	p := &AtomicProvider{}
	p.val.Store(initial)
	return p
}

// Current returns the most recently stored Status.
//
// Callers should read Current() once per logical operation and act on
// that snapshot; reading multiple times within a single decision can
// race with a concurrent Set() if the license is being revoked. The
// atomic load is safe at the memory-model level; the constraint is
// logical (don't make decisions on a half-changed state).
func (p *AtomicProvider) Current() Status {
	return p.val.Load().(Status)
}

// Set replaces the current Status. Called by the heartbeat client when
// the license server reports the license has been revoked, and at any
// other point where the in-memory license snapshot needs updating
// (e.g. test setup, hot reload).
func (p *AtomicProvider) Set(s Status) {
	p.val.Store(s)
}
