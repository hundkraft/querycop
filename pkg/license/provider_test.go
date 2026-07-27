package license

import (
	"sync"
	"sync/atomic"
	"testing"
)

func TestAtomicProvider_RoundTrip(t *testing.T) {
	initial := Status{Valid: true, Tier: TierPro}
	p := NewAtomicProvider(initial)

	if got := p.Current(); got.Tier != TierPro {
		t.Errorf("Current().Tier = %s, want %s", got.Tier, TierPro)
	}

	next := Status{Valid: true, Tier: TierEnterprise}
	p.Set(next)

	if got := p.Current(); got.Tier != TierEnterprise {
		t.Errorf("after Set: Current().Tier = %s, want %s", got.Tier, TierEnterprise)
	}
}

// TestAtomicProvider_ConcurrentSetGet exercises 64 reader goroutines
// against a writer to validate atomic.Value usage. Run with -race to
// surface any data race. The runtime's atomic.Value enforces a single
// concrete type for all Store calls, so a wrongly-typed payload would
// also panic here.
func TestAtomicProvider_ConcurrentSetGet(t *testing.T) {
	p := NewAtomicProvider(Status{Valid: true, Tier: TierPro})

	const readers = 64
	const writes = 1000
	var wg sync.WaitGroup
	var stop atomic.Bool

	for i := 0; i < readers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for !stop.Load() {
				_ = p.Current()
			}
		}()
	}

	for i := 0; i < writes; i++ {
		if i%2 == 0 {
			p.Set(Status{Valid: true, Tier: TierPro})
		} else {
			p.Set(Status{Valid: false, Tier: TierCommunity, Error: "revoked"})
		}
	}

	stop.Store(true)
	wg.Wait()
}

// TestAtomicProvider_HeartbeatDowngradeRoundTrip exercises the canonical
// ENTITLEMENTS-4 path: bootstrap creates Provider with a valid Pro
// Status; heartbeat later marks it Community; subsequent reads return
// the new Status.
//
// Future Pro-gated managers (Slack notifier, file audit logger, session
// recorder, AI scorer) will use this exact pattern at gate-time in the
// E4-B / E4-C / E4-D PRs.
func TestAtomicProvider_HeartbeatDowngradeRoundTrip(t *testing.T) {
	p := NewAtomicProvider(Status{
		Valid:           true,
		Tier:            TierPro,
		EnabledFeatures: DefaultFeaturesForTier(TierPro),
	})

	// Pre-downgrade: Pro features enabled
	if !p.Current().IsFeatureEnabled(FeatureMasking) {
		t.Fatal("pre-downgrade: masking should be enabled (Pro default)")
	}

	// Simulate heartbeat-driven downgrade
	p.Set(Status{
		Valid:           true,
		Tier:            TierCommunity,
		EnabledFeatures: DefaultFeaturesForTier(TierCommunity),
	})

	// Post-downgrade: Pro features must be disabled
	if p.Current().IsFeatureEnabled(FeatureMasking) {
		t.Fatal("post-downgrade: masking must be disabled (Community has no runtime features)")
	}
	if got := p.Current().Tier; got != TierCommunity {
		t.Errorf("Tier = %s, want %s", got, TierCommunity)
	}
}
