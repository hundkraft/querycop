package main

import (
	"github.com/hundkraft/querycop/pkg/api"
	"github.com/hundkraft/querycop/pkg/proxy"
)

// OSS-SPLIT S1 PR4b: proxy hotpath の Pro セキュリティ機能 (notify / webhook /
// masking / breakglass / session / metrics) を build tag で分離するための
// 配線シーム。
//
// 背景: PR4a で proxy パッケージ自体は6パッケージへの import を断った
// (proxy 内 seam interface 経由)。PR4b では6パッケージに //go:build pro を
// 付け、community バイナリのシンボル表から完全に消す。そのため、これら
// パッケージを構築・配線していた run() (main.go, タグなし) のコードを
// タグ側へ寄せる必要がある。
//
// この struct は run() がタグを意識せずに受け取れる「契約」。実体の構築は
// buildSecurityFeatures がタグで分岐する:
//   - pro       (security_features_pro.go):       6パッケージを構築・配線
//   - community (security_features_community.go): すべて nil/no-op
//
// proxy / api パッケージ自体は pro タグ対象外 (community にも含まれる) なので
// この契約ファイルは proxy.InterceptorOption / proxy.MetricsSink /
// api.HandlerOption を直接参照してよい。pro 専用なのは6パッケージの具象型
// (notify.Notifier 等) だけで、それらは pro 側の builder に閉じ込める。
//
// run() は返り値を interceptor option / proxy.Config.Metrics /
// api.HandlerOption へそのまま流すだけ。community では空 slice / nil が
// 流れ、proxy・api 側の既存 nil ガードがそのまま「機能無効」経路になる
// (PR4a で確立した nilish 正規化と同じ思想)。
type securityFeatures struct {
	// ProxyOpts は interceptor へ渡す option 群 (notifier / metrics /
	// breakglass / webhook / session / masking)。community では空。
	ProxyOpts []proxy.InterceptorOption

	// Metrics は proxy.Config.Metrics に入れる MetricsSink。community では
	// nil interface (proxy 側の nil ガードでメトリクス無効)。MetricsSink は
	// interface なので nil を入れても typed-nil トラップは起きない。
	Metrics proxy.MetricsSink

	// APIOpts は api.NewHandler へ渡す Pro 機能 option (WithMetrics /
	// WithMaskingEngine / WithBreakGlass / WithSessionRecorder)。
	// community では空 (= 該当 API フィールドは nil、route は
	// registerProRoutes が未登録)。
	APIOpts []api.HandlerOption

	// MaskingEnabled は "feature status" ログの masking フラグ。
	// community では常に false。
	MaskingEnabled bool

	// Stop は shutdown 時に呼ぶ停止関数 (webhook dispatcher の drain 等)。
	// community では no-op。冪等。
	Stop func()
}
