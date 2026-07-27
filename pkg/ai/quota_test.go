package ai

import (
	"sync"
	"testing"
	"time"

	"github.com/hundkraft/querycop/pkg/license"
)

// proStatus / communityStatus / enterpriseStatus are local helpers for
// E4-D tests in this package. Other test files in pkg/ai don't need
// license.Status, so we keep them here rather than introducing a
// shared test helper file.

func proStatus() license.Status {
	return license.Status{
		Valid:           true,
		Tier:            license.TierPro,
		EnabledFeatures: license.DefaultFeaturesForTier(license.TierPro),
	}
}

func communityStatus() license.Status {
	return license.Status{
		Valid:           true,
		Tier:            license.TierCommunity,
		EnabledFeatures: license.DefaultFeaturesForTier(license.TierCommunity),
	}
}

func enterpriseStatus() license.Status {
	return license.Status{
		Valid:           true,
		Tier:            license.TierEnterprise,
		EnabledFeatures: license.DefaultFeaturesForTier(license.TierEnterprise),
	}
}

// TestQuotaTracker_TryConsume_BasicCount: Community cap=100; the first
// 100 calls succeed, the 101st returns false (without incrementing).
func TestQuotaTracker_TryConsume_BasicCount(t *testing.T) {
	p := license.NewAtomicProvider(communityStatus())
	q := NewQuotaTracker(p)

	for i := 0; i < 100; i++ {
		if !q.TryConsume() {
			t.Fatalf("call %d: TryConsume returned false unexpectedly (cap=100)", i+1)
		}
	}
	if q.TryConsume() {
		t.Error("101st call: TryConsume should return false (cap exhausted)")
	}
	if got := q.Used(); got != 100 {
		t.Errorf("Used()=%d, want 100 (the failed 101st call must NOT increment)", got)
	}
}

// TestQuotaTracker_DailyReset: when the injected clock crosses UTC
// midnight, the next TryConsume resets the counter. Without clock
// injection this would require sleeping until midnight, which is
// flaky and slow.
func TestQuotaTracker_DailyReset(t *testing.T) {
	p := license.NewAtomicProvider(communityStatus())
	q := NewQuotaTracker(p)

	day1Noon := time.Date(2026, 5, 4, 12, 0, 0, 0, time.UTC)
	q.SetClock(func() time.Time { return day1Noon })

	// Exhaust quota on day 1.
	for i := 0; i < 100; i++ {
		q.TryConsume()
	}
	if q.TryConsume() {
		t.Fatal("day 1 101st call should be false (cap exhausted)")
	}

	// Advance to day 2; counter should reset on the first
	// TryConsume of the new UTC day.
	day2Morning := day1Noon.AddDate(0, 0, 1).Add(-2 * time.Hour) // still day 2 in UTC
	q.SetClock(func() time.Time { return day2Morning })
	if !q.TryConsume() {
		t.Error("day 2 first call: TryConsume should return true (reset)")
	}
	if got := q.Used(); got != 1 {
		t.Errorf("after reset: Used()=%d, want 1", got)
	}
}

// TestQuotaTracker_HeartbeatDowngradeReducesCap: Pro license uses
// 5000/day, then the provider is mutated to Community (100). With 100
// already consumed, the next call must return false (the cap dropped
// below the existing usage).
func TestQuotaTracker_HeartbeatDowngradeReducesCap(t *testing.T) {
	p := license.NewAtomicProvider(proStatus())
	q := NewQuotaTracker(p)

	// Consume 100 under Pro (5000 cap → no rejection yet).
	for i := 0; i < 100; i++ {
		if !q.TryConsume() {
			t.Fatalf("Pro call %d: TryConsume false (should fit in 5000 cap)", i+1)
		}
	}

	// Heartbeat-style downgrade.
	p.Set(communityStatus())

	// used=100, new cap=100 → 100 >= 100 → false.
	if q.TryConsume() {
		t.Error("after Pro→Community downgrade with used==cap: 101st call should be false")
	}
}

// TestQuotaTracker_ZeroIsUnlimited: Enterprise cap=0 means unlimited.
// Many calls should never trip the gate.
func TestQuotaTracker_ZeroIsUnlimited(t *testing.T) {
	p := license.NewAtomicProvider(enterpriseStatus())
	q := NewQuotaTracker(p)

	for i := 0; i < 10000; i++ {
		if !q.TryConsume() {
			t.Fatalf("Enterprise call %d: TryConsume false (cap should be 0=unlimited)", i+1)
		}
	}
}

// TestQuotaTracker_NilProviderUnlimited: legacy / test path with no
// provider should treat the cap as 0 = unlimited.
func TestQuotaTracker_NilProviderUnlimited(t *testing.T) {
	q := NewQuotaTracker(nil)
	for i := 0; i < 1000; i++ {
		if !q.TryConsume() {
			t.Errorf("nil provider call %d: should be unlimited", i+1)
		}
	}
}

// TestQuotaTracker_ConcurrentTryConsume verifies the mutex protects
// the counter under concurrent callers (race detector friendly).
// We use 10 goroutines × 20 calls against a cap of 100; the total
// count of true returns should equal 100, and the rest false.
func TestQuotaTracker_ConcurrentTryConsume(t *testing.T) {
	p := license.NewAtomicProvider(communityStatus())
	q := NewQuotaTracker(p)

	const workers = 10
	const perWorker = 20

	var wg sync.WaitGroup
	var trueCount, falseCount sync.Map // use as atomic counters per goroutine
	for w := 0; w < workers; w++ {
		w := w
		wg.Add(1)
		go func() {
			defer wg.Done()
			tn, fn := 0, 0
			for i := 0; i < perWorker; i++ {
				if q.TryConsume() {
					tn++
				} else {
					fn++
				}
			}
			trueCount.Store(w, tn)
			falseCount.Store(w, fn)
		}()
	}
	wg.Wait()

	totalTrue := 0
	totalFalse := 0
	trueCount.Range(func(_, v any) bool { totalTrue += v.(int); return true })
	falseCount.Range(func(_, v any) bool { totalFalse += v.(int); return true })

	if totalTrue != 100 {
		t.Errorf("totalTrue=%d, want 100 (cap)", totalTrue)
	}
	if totalFalse != workers*perWorker-100 {
		t.Errorf("totalFalse=%d, want %d", totalFalse, workers*perWorker-100)
	}
	if got := q.Used(); got != 100 {
		t.Errorf("Used()=%d, want 100", got)
	}
}
