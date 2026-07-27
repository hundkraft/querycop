package main

// ENT-S3: tests for the audit-retention resolution
// (effectiveAuditRetentionDays). Reuses proStatus() / communityStatus()
// from bootstrap_ent_s1_test.go.

import (
	"testing"

	"github.com/hundkraft/querycop/pkg/license"
)

func enterpriseStatus() license.Status {
	return license.Status{
		Valid:           true,
		Tier:            license.TierEnterprise,
		EnabledFeatures: license.DefaultFeaturesForTier(license.TierEnterprise),
	}
}

func TestEffectiveAuditRetentionDays_NilProviderUnlimited(t *testing.T) {
	days, _ := effectiveAuditRetentionDays("7", nil)
	if days != 0 {
		t.Errorf("nil provider: days = %d, want 0 (unlimited, never prune)", days)
	}
}

func TestEffectiveAuditRetentionDays_EnterpriseEnvHonored(t *testing.T) {
	lp := license.NewAtomicProvider(enterpriseStatus())
	days, source := effectiveAuditRetentionDays("7", lp)
	if days != 7 || source != "env-enterprise" {
		t.Errorf("enterprise + env=7: got (%d, %q), want (7, env-enterprise)", days, source)
	}
}

func TestEffectiveAuditRetentionDays_EnterpriseEnvZeroIsOptOut(t *testing.T) {
	// Enterprise can explicitly opt out of pruning with 0.
	lp := license.NewAtomicProvider(enterpriseStatus())
	days, source := effectiveAuditRetentionDays("0", lp)
	if days != 0 || source != "env-enterprise" {
		t.Errorf("enterprise + env=0: got (%d, %q), want (0, env-enterprise)", days, source)
	}
}

func TestEffectiveAuditRetentionDays_ProEnvIgnored(t *testing.T) {
	// Pro lacks FeatureAuditRetentionControls: the env must NOT extend
	// (nor shrink) the window; the license limit (30) applies.
	lp := license.NewAtomicProvider(proStatus())
	days, source := effectiveAuditRetentionDays("365", lp)
	if days != 30 || source != "license-limit" {
		t.Errorf("pro + env=365: got (%d, %q), want (30, license-limit)", days, source)
	}
}

func TestEffectiveAuditRetentionDays_ProDefault30(t *testing.T) {
	lp := license.NewAtomicProvider(proStatus())
	days, _ := effectiveAuditRetentionDays("", lp)
	if days != 30 {
		t.Errorf("pro, no env: days = %d, want 30 (license limit)", days)
	}
}

func TestEffectiveAuditRetentionDays_CommunityUnlimited(t *testing.T) {
	// Community's limit is 0 (n/a — it has no persistent audit file).
	lp := license.NewAtomicProvider(communityStatus())
	days, _ := effectiveAuditRetentionDays("", lp)
	if days != 0 {
		t.Errorf("community: days = %d, want 0", days)
	}
}

func TestEffectiveAuditRetentionDays_InvalidEnvFallsToLicenseLimit(t *testing.T) {
	lp := license.NewAtomicProvider(enterpriseStatus())
	for _, raw := range []string{"abc", "-5", "7.5"} {
		days, source := effectiveAuditRetentionDays(raw, lp)
		// Enterprise license limit is 0 (default unlimited).
		if days != 0 || source != "license-limit (invalid env value)" {
			t.Errorf("enterprise + env=%q: got (%d, %q), want (0, license-limit (invalid env value))", raw, days, source)
		}
	}
}

// TestEffectiveAuditRetentionDays_RuntimeDowngrade proves the resolver
// re-reads the live license: an Enterprise deploy with a long custom
// window that gets heartbeat-downgraded to Pro loses the override and
// the Pro 30-day cap reinstates on the next retention run.
func TestEffectiveAuditRetentionDays_RuntimeDowngrade(t *testing.T) {
	lp := license.NewAtomicProvider(enterpriseStatus())
	days, _ := effectiveAuditRetentionDays("365", lp)
	if days != 365 {
		t.Fatalf("before downgrade: days = %d, want 365", days)
	}
	lp.Set(proStatus())
	days, source := effectiveAuditRetentionDays("365", lp)
	if days != 30 || source != "license-limit" {
		t.Errorf("after downgrade: got (%d, %q), want (30, license-limit)", days, source)
	}
}

// failingAuditLogger + TestRunRetentionOnce_SessionPruneAuditFailureIsLoud は
// pkg/session (pro 限定) を使うため bootstrap_ent_s3_pro_test.go へ移設
// (OSS-SPLIT S1 PR4b)。
