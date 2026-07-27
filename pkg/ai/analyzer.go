package ai

// DefaultAutoApproveThreshold はauto_approve判定のデフォルト閾値。
// スコアがこの値未満なら自動承認と判定する。
const DefaultAutoApproveThreshold = 20

// MaxAIResponseSize はAI APIレスポンスボディの最大読み取りサイズ（64KB）。
// AIの期待レスポンスは小さなJSON（数百バイト）なので十分な上限。
const MaxAIResponseSize = 64 * 1024

// RiskReport はAIによるSQL文のリスク判定結果。
type RiskReport struct {
	Score          int    `json:"score"`                    // 0-100 (100が最も危険)
	Reason         string `json:"reason"`                   // 危険である理由
	IsSQLInjection bool   `json:"is_sql_injection"`         // SQLインジェクション検知フラグ
	InjectionType  string `json:"injection_type,omitempty"` // インジェクション種別 (union, boolean, time-based, comment, stacked等)
}

// ShouldAutoApprove はサーバーサイドでスコア閾値に基づき自動承認を判定する。
// AIの応答を直接信用せず、スコアの数値でサーバーが判断する（プロンプトインジェクション対策）。
func (r RiskReport) ShouldAutoApprove(threshold int) bool {
	return r.Score >= 0 && r.Score < threshold
}

// Analyzer はSQLクエリのリスクを分析するインターフェース。
// テスト時にモックに差し替え可能。
type Analyzer interface {
	AnalyzeSQL(query string) (RiskReport, error)
}
