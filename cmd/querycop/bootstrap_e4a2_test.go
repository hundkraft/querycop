package main

// ENTITLEMENTS-4 E4-A2: tests for the build-time license gates added to
// validateDBType / buildPolicy / buildStateStore / buildOIDCProvider.
//
// validateDBType and buildStateStore call os.Exit(1) on policy violation so
// they can't be exercised cleanly without a subprocess harness; their gates
// are verified end-to-end by CI smoke tests in a follow-up. buildPolicy and
// buildOIDCProvider return their values, so they're directly testable.
//
// OSS-SPLIT S1: buildOIDCProvider のテストは bootstrap_e4a2_pro_test.go
// (//go:build pro) へ分離 — 関数自体が bootstrap_pro.go に移ったため。

import (
	"testing"

	"github.com/hundkraft/querycop/pkg/license"
)

// TestBuildPolicy_GitOpsRequiresProLicense verifies that PolicyFile is
// silently ignored on Community (the gate falls back to env-based RBAC).
//
// We deliberately point PolicyFile at a non-existent path: if the gate did
// NOT fire, LoadPolicyFromFile would try to read it and call os.Exit(1).
// Reaching the assertion line proves the gate skipped the file load.
func TestBuildPolicy_GitOpsRequiresProLicense(t *testing.T) {
	cfg := &runtimeConfig{
		PolicyFile: "/nonexistent/path/policy.json",
	}
	commLic := license.Status{
		Valid:           true,
		Tier:            license.TierCommunity,
		EnabledFeatures: license.DefaultFeaturesForTier(license.TierCommunity),
	}
	engine := buildPolicy(cfg, commLic)
	if engine == nil {
		t.Fatal("Community: expected non-nil engine (env-based RBAC fallback)")
	}
}

// TestBuildPolicy_GitOpsAllowedOnPro verifies that on Pro, the absence of
// PolicyFile takes the env/default path. We can't easily exercise the
// success path (it would require a real policy file), but we can verify
// that with no PolicyFile set, the function works the same regardless of
// tier — i.e. the gate doesn't block the default path.
func TestBuildPolicy_GitOpsAllowedOnPro(t *testing.T) {
	cfg := &runtimeConfig{} // no PolicyFile
	proLic := license.Status{
		Valid:           true,
		Tier:            license.TierPro,
		EnabledFeatures: license.DefaultFeaturesForTier(license.TierPro),
	}
	engine := buildPolicy(cfg, proLic)
	if engine == nil {
		t.Fatal("Pro + no PolicyFile: expected non-nil engine")
	}
}

// TestBuildOIDCProvider_* は bootstrap_e4a2_pro_test.go (//go:build pro)。
