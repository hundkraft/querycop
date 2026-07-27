package proxy

import (
	"github.com/hundkraft/querycop/pkg/ai"
	"github.com/hundkraft/querycop/pkg/auth"
)

// decisionEvaluator は policy engine と AI analyzer への依存をまとめる sub-component。
// ApprovalInterceptor が god object 化していた問題を避けるため、判定ロジックを責務別に分離した。
//
// 背景:
//   - policy と analyzer は「クエリを評価してリスク/権限を返す」という共通責務を持つ
//   - これらを decisionEvaluator に集約することで、判定ロジックのテストが容易になる
//   - 将来的に policy/analyzer の interface 抽象化を行う際も、ここを起点に拡張可能
//
// 注: ApprovalInterceptor 側の既存フィールド (a.policy, a.analyzer) は後方互換のため残しており、
// decisionEvaluator は同じポインタを参照する軽量 facade として動作する。
type decisionEvaluator struct {
	policy   *auth.PolicyEngine // nil なら policy 無効
	analyzer ai.Analyzer        // nil なら AI 無効
}

// newDecisionEvaluator は ApprovalInterceptor の構築時に呼ばれる。
// 設定されていない依存は nil のまま保持される (メソッドで nil チェックする)。
func newDecisionEvaluator(policy *auth.PolicyEngine, analyzer ai.Analyzer) *decisionEvaluator {
	return &decisionEvaluator{policy: policy, analyzer: analyzer}
}

// PolicyEnabled は policy engine が設定されているか返す。
func (d *decisionEvaluator) PolicyEnabled() bool {
	return d.policy != nil
}

// AIEnabled は AI analyzer が設定されているか返す。
func (d *decisionEvaluator) AIEnabled() bool {
	return d.analyzer != nil
}

// EvaluatePolicy は RBAC ポリシーを評価して decision を返す。
// policy 未設定時は DecisionRequireHuman (caller 側で別途ハンドル)。
func (d *decisionEvaluator) EvaluatePolicy(user string, action auth.Action, sql string) auth.Decision {
	if d.policy == nil {
		return auth.DecisionRequireHuman
	}
	return d.policy.EvaluateWithQuery(user, action, sql)
}

// GetRole は policy engine からロールを取得する。policy 未設定時は空文字列。
func (d *decisionEvaluator) GetRole(user string) auth.Role {
	if d.policy == nil {
		return ""
	}
	return d.policy.GetRole(user)
}

// AutoApproveThreshold は user に適用される auto-approve 閾値を返す。
// policy 未設定または user が空の場合は DefaultAutoApproveThreshold。
func (d *decisionEvaluator) AutoApproveThreshold(user string) int {
	if d.policy == nil || user == "" {
		return ai.DefaultAutoApproveThreshold
	}
	return d.policy.AutoApproveThreshold(user)
}

// AnalyzeAI は AI analyzer でリスクスコアを取得する。analyzer 未設定時は zero value + nil error。
// ai.Analyzer.AnalyzeSQL は value return のため、呼び出し側で有効性チェックが必要。
func (d *decisionEvaluator) AnalyzeAI(sql string) (ai.RiskReport, error) {
	if d.analyzer == nil {
		return ai.RiskReport{}, nil
	}
	return d.analyzer.AnalyzeSQL(sql)
}
