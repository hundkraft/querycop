package main

// ENT-S2: tests for the custom-AI-model two-layer gate
// (customModelResolver). Mirrors ENT-S1: the resolver re-reads the live
// license on every call and fails safe to "" (provider default model)
// for nil provider / Community / downgrade. Reuses proStatus() /
// communityStatus() from bootstrap_ent_s1_test.go.

import (
	"testing"

	"github.com/hundkraft/querycop/pkg/license"
)

func TestCustomModelResolver_ProUsesCustom(t *testing.T) {
	const custom = "gpt-4o"
	lp := license.NewAtomicProvider(proStatus())
	resolve := customModelResolver(custom, lp)
	if got := resolve(); got != custom {
		t.Errorf("Pro: resolver returned %q, want custom %q", got, custom)
	}
}

func TestCustomModelResolver_CommunityUsesDefault(t *testing.T) {
	const custom = "gpt-4o"
	lp := license.NewAtomicProvider(communityStatus())
	resolve := customModelResolver(custom, lp)
	if got := resolve(); got != "" {
		t.Errorf("Community: resolver must return empty (provider default), got %q", got)
	}
}

func TestCustomModelResolver_NilProviderUsesDefault(t *testing.T) {
	resolve := customModelResolver("gpt-4o", nil)
	if got := resolve(); got != "" {
		t.Errorf("nil provider: resolver must return empty (provider default), got %q", got)
	}
}

// TestCustomModelResolver_RuntimeDowngrade proves the resolver reverts to
// the provider-default model when the live license loses the feature
// mid-process (heartbeat downgrade), without rebuilding the analyzer.
func TestCustomModelResolver_RuntimeDowngrade(t *testing.T) {
	const custom = "gpt-4o"
	lp := license.NewAtomicProvider(proStatus())
	resolve := customModelResolver(custom, lp)

	if got := resolve(); got != custom {
		t.Fatalf("before downgrade: want custom %q, got %q", custom, got)
	}
	lp.Set(communityStatus())
	if got := resolve(); got != "" {
		t.Errorf("after downgrade: resolver must revert to empty (provider default), got %q", got)
	}
}
