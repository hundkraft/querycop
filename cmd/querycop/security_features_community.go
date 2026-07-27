//go:build !pro

package main

// OSS-SPLIT S1 PR4b: security_features_pro.go の community 版 stub。
// notify / webhook / masking / breakglass / session / metrics の6パッケージは
// community バイナリに含まれない。シグネチャは pro 側と一致させること。
//
// community ビルドでは proxy にこれら機能の option を一切渡さない (空 slice)。
// proxy 側の既存 nil ガードがそのまま「機能無効」経路になる:
//   - notifier nil       → push 通知なし (承認は dashboard /requests + /approve)
//   - metrics nil        → メトリクス収集なし (/metrics route も api 側で未登録)
//   - breakglass nil     → break-glass バイパスなし
//   - webhook nil        → webhook fan-out なし
//   - session nil        → session 記録なし
//   - masking nil        → 行データ masking なし
//
// 監査証跡 / セキュリティ機能が黙って消える事故を避けるため、関連 env が
// 設定されている場合は起動時に warn を出す (bootstrap_community.go の方針と同じ)。

import (
	"log/slog"

	"github.com/hundkraft/querycop/pkg/api"
	"github.com/hundkraft/querycop/pkg/cluster"
	"github.com/hundkraft/querycop/pkg/license"
)

// buildSecurityFeatures は community ビルドでは何も配線しない。
// 引数 wsHub / stateStore / lp は pro 版とシグネチャを揃えるためだけに
// 受け取る (未使用)。
func buildSecurityFeatures(cfg *runtimeConfig, deps *dependencies, wsHub *api.Hub, stateStore cluster.StateStore, lp license.Provider) securityFeatures {
	// Pro 専用 env が設定されていたら ignore する旨を warn (graceful degradation)。
	// proxy ↔ client の plaintext / 承認フロー自体は Community でも動く。
	if cfg.SlackWebhookURL != "" {
		slog.Warn("GATEKEEPER_SLACK_WEBHOOK_URL ignored: Slack approval notifications are not included in the Community build. " +
			"Approvals continue to work via the dashboard (/requests, /approve, /reject). See https://querycop.com/pricing")
	}
	if cfg.WebhookFile != "" {
		slog.Warn("GATEKEEPER_WEBHOOK_FILE ignored: webhook integrations are not included in the Community build. "+
			"See https://querycop.com/pricing",
			slog.String("file", cfg.WebhookFile))
	}
	if cfg.SessionFile != "" {
		slog.Warn("GATEKEEPER_SESSION_FILE ignored: session recording is not included in the Community build. "+
			"See https://querycop.com/pricing",
			slog.String("file", cfg.SessionFile))
	}
	if cfg.MaskingFile != "" {
		slog.Warn("GATEKEEPER_MASKING_FILE ignored: data masking is not included in the Community build. "+
			"See https://querycop.com/pricing",
			slog.String("file", cfg.MaskingFile))
	}

	return securityFeatures{
		// すべて zero value: ProxyOpts/APIOpts は nil slice (range で no-op)、
		// Metrics は nil interface、MaskingEnabled は false。
		Stop: func() {}, // no-op (閉じるリソース無し)
	}
}
