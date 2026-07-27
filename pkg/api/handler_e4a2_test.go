package api

// ENTITLEMENTS-4 E4-A2 shared test helpers.
//
// OSS-SPLIT S1 PR4b: communityProvider / proProvider はタグなし側の多くの
// テスト (community-safe + pro) から参照されるためここ (タグなし) に残す。
// /metrics route を叩く gate テスト (TestHandleMetrics_* /
// TestNewHandler_FailClosed*) は pkg/metrics を import し、route も pro ビルド
// のみ登録されるため handler_e4a2_metrics_pro_test.go (//go:build pro) へ移設。

import (
	"github.com/hundkraft/querycop/pkg/license"
)

// communityProvider returns an AtomicProvider seeded with a Community-tier
// Status (no FeaturePrometheusMetrics, no FeatureOIDCSSO).
func communityProvider() *license.AtomicProvider {
	return license.NewAtomicProvider(license.Status{
		Valid:           true,
		Tier:            license.TierCommunity,
		EnabledFeatures: license.DefaultFeaturesForTier(license.TierCommunity),
	})
}

// proProvider returns an AtomicProvider seeded with Pro tier (no Enterprise
// features, but has Prometheus metrics).
func proProvider() *license.AtomicProvider {
	return license.NewAtomicProvider(license.Status{
		Valid:           true,
		Tier:            license.TierPro,
		EnabledFeatures: license.DefaultFeaturesForTier(license.TierPro),
	})
}
