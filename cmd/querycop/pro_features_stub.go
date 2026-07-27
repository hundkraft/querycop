//go:build !pro

package main

import (
	"github.com/hundkraft/querycop/pkg/ai"
	"github.com/hundkraft/querycop/pkg/api"
	"github.com/hundkraft/querycop/pkg/auth"
)

// buildProFeatures の community 版 no-op。Pro コンポーネント
// (jit/review) はバイナリに含まれないため何も構築しない。
// シグネチャは pro_features.go (//go:build pro) と一致させること。
func buildProFeatures(cfg *runtimeConfig, deps *dependencies, analyzer ai.Analyzer, policyEngine *auth.PolicyEngine) (apiOpts []api.HandlerOption, jitEnabled bool, stop func()) {
	return nil, false, func() {}
}
