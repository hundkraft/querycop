package main

// ENT-S1: tests for the custom-AI-prompt two-layer gate
// (customPromptResolver). The resolver is the runtime half — it re-reads
// the live license on every call so a heartbeat downgrade reverts to the
// default prompt without a restart.

import (
	"testing"

	"github.com/hundkraft/querycop/pkg/ai"
	"github.com/hundkraft/querycop/pkg/license"
)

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

func TestCustomPromptResolver_ProUsesCustom(t *testing.T) {
	const custom = "MY-CUSTOM-PROMPT"
	lp := license.NewAtomicProvider(proStatus())
	resolve := customPromptResolver(custom, lp)
	if got := resolve(); got != custom {
		t.Errorf("Pro: resolver returned %q, want custom %q", got, custom)
	}
}

func TestCustomPromptResolver_CommunityUsesDefault(t *testing.T) {
	const custom = "MY-CUSTOM-PROMPT"
	lp := license.NewAtomicProvider(communityStatus())
	resolve := customPromptResolver(custom, lp)
	if got := resolve(); got != ai.SystemPrompt {
		t.Errorf("Community: resolver must return the default prompt, got %q", got)
	}
}

func TestCustomPromptResolver_NilProviderUsesDefault(t *testing.T) {
	// Library embedder without a license provider: safe direction is the
	// default prompt (never leak the paid surface).
	resolve := customPromptResolver("X", nil)
	if got := resolve(); got != ai.SystemPrompt {
		t.Errorf("nil provider: resolver must return the default prompt, got %q", got)
	}
}

// TestCustomPromptResolver_RuntimeDowngrade proves the resolver reverts
// to the default prompt when the live license loses the feature mid-process
// (heartbeat downgrade), without rebuilding the analyzer.
func TestCustomPromptResolver_RuntimeDowngrade(t *testing.T) {
	const custom = "MY-CUSTOM-PROMPT"
	lp := license.NewAtomicProvider(proStatus())
	resolve := customPromptResolver(custom, lp)

	if got := resolve(); got != custom {
		t.Fatalf("before downgrade: want custom %q, got %q", custom, got)
	}

	// Simulate a heartbeat-driven downgrade to Community.
	lp.Set(communityStatus())

	if got := resolve(); got != ai.SystemPrompt {
		t.Errorf("after downgrade: resolver must revert to default prompt, got %q", got)
	}
}
