package ai

import (
	"sync"
	"time"

	"github.com/hundkraft/querycop/pkg/license"
)

// QuotaTracker counts external AI calls per UTC day for the
// ai_requests_per_day limit (ENTITLEMENTS-4-D). Used by TrackedAnalyzer
// at the per-call boundary; on TryConsume() == false the caller MUST
// degrade to a static rule-based scoring instead of returning an
// error — proxy traffic must never block on AI quota
// (docs/entitlements.md §7.4).
//
// Cap semantics (matches Limits.GetAIRequestsPerDay):
//
//	cap == 0  → unlimited (Enterprise / nil-provider / legacy)
//	cap >  0  → numeric daily limit (Community 100, Pro 5000)
//
// The cap is read from provider.Current() on every TryConsume call,
// so heartbeat downgrades take effect immediately without restarting
// the process.
type QuotaTracker struct {
	mu       sync.Mutex
	today    time.Time // UTC midnight of the day "used" was last reset for
	used     int
	provider license.Provider
	now      func() time.Time // injected; defaults to time.Now
}

// NewQuotaTracker returns a tracker bound to the given Provider.
// Pass nil to disable gating (TryConsume always returns true).
func NewQuotaTracker(p license.Provider) *QuotaTracker {
	return &QuotaTracker{
		provider: p,
		now:      time.Now,
		today:    toUTCMidnight(time.Now()),
	}
}

// SetClock replaces the time source. Test-only — injects a deterministic
// clock so tests can simulate UTC midnight rollovers without sleeping
// real time. Resets the tracker's day baseline + used counter so the
// next TryConsume reads "fresh" against the injected clock.
func (q *QuotaTracker) SetClock(now func() time.Time) {
	q.mu.Lock()
	q.now = now
	q.today = toUTCMidnight(now())
	q.used = 0
	q.mu.Unlock()
}

// TryConsume reserves a single external-AI-call slot for the current
// UTC day. Returns true if the call may proceed (and increments the
// counter); returns false if the daily cap is exhausted (caller must
// degrade — counter NOT incremented).
//
// Internally rolls the counter at UTC midnight: when the current
// clock day differs from the day "used" was last incremented for,
// "used" is reset to 0 before the cap check.
func (q *QuotaTracker) TryConsume() bool {
	q.mu.Lock()
	defer q.mu.Unlock()

	today := toUTCMidnight(q.now())
	if !today.Equal(q.today) {
		q.used = 0
		q.today = today
	}

	cap := 0
	if q.provider != nil {
		cap = q.provider.Current().GetAIRequestsPerDay()
	}
	if cap == 0 {
		// 0 = unlimited (Enterprise default, nil provider, legacy fallback).
		// Increment for observability but never reject.
		q.used++
		return true
	}

	if q.used >= cap {
		return false
	}
	q.used++
	return true
}

// Used returns the current day's external-call count. Observability
// hook for /license API and tests; not used by the hot path.
func (q *QuotaTracker) Used() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.used
}

func toUTCMidnight(t time.Time) time.Time {
	u := t.UTC()
	return time.Date(u.Year(), u.Month(), u.Day(), 0, 0, 0, 0, time.UTC)
}
