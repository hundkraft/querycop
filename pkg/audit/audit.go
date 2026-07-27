package audit

import "time"

// EventType は監査イベントの種類。
type EventType string

const (
	EventPassthrough        EventType = "passthrough"          // 非破壊的クエリ通過
	EventBlocked            EventType = "blocked"              // 承認待ちでブロック
	EventApproved           EventType = "approved"             // 人間が承認
	EventRejected           EventType = "rejected"             // 人間が却下
	EventTimeout            EventType = "timeout"              // タイムアウト
	EventPolicyDeny         EventType = "policy_deny"          // ポリシーで拒否
	EventPolicyAllow        EventType = "policy_allow"         // ポリシーで自動承認
	EventAutoApproved       EventType = "auto_approved"        // AIスコアで自動承認
	EventDataGuardViolation EventType = "data_guard_violation" // データガード違反
	EventBreakGlass         EventType = "break_glass"          // Break-Glassバイパス
	EventRetentionPrune     EventType = "retention_prune"      // ENT-S3: retention prune 実行記録（自己監査）
)

// Entry は1つの監査ログエントリ。
//
// Chain フィールド（PrevHash / Hash）は tamper evidence 用で HMAC chain モード
// （`GATEKEEPER_AUDIT_HMAC_KEY` が設定されたとき）のみ FileLogger が書き込む。
// HMAC が無効なら omitempty で JSONL から省略され、既存ログファイルと互換を保つ。
type Entry struct {
	ID         string    `json:"id"`
	Timestamp  time.Time `json:"timestamp"`
	EventType  EventType `json:"event_type"`
	SessionID  string    `json:"session_id"`
	DBUser     string    `json:"db_user"`
	Database   string    `json:"database"`
	ClientAddr string    `json:"client_addr"`
	Query      string    `json:"query"` // sanitize済み（先頭500文字）
	RiskScore  int       `json:"risk_score"`
	RiskReason string    `json:"risk_reason"`
	Approver   string    `json:"approver"` // "api", "policy", "ai", "timeout"
	Decision   string    `json:"decision"` // "allow", "deny"

	// Chain integrity (S-07, optional, populated only when HMAC key is configured):
	// PrevHash は前 entry の Hash を継承する。ファイル先頭の entry は "genesis"（空）。
	// Hash は HMAC-SHA256(key, canonical_json(entry_without_hash_fields) || PrevHash) の16進表現。
	PrevHash string `json:"prev_hash,omitempty"`
	Hash     string `json:"hash,omitempty"`
}

// Logger は監査ログの記録インターフェース。
type Logger interface {
	Log(entry Entry) error
	Query(filter Filter) ([]Entry, error) // ログの検索
	Close() error
}

// Filter は監査ログの検索条件。
type Filter struct {
	Since     *time.Time // この時刻以降
	Until     *time.Time // この時刻まで
	DBUser    string     // ユーザー名フィルタ
	Database  string     // データベース名フィルタ
	EventType EventType  // イベントタイプフィルタ
	Limit     int        // 最大件数（デフォルト100）
}

// PruneResult summarizes a Prune run (ENT-S3 retention enforcement).
//
// OSS-SPLIT S1: Prune の実装 (retention.go) は //go:build pro だが、結果型は
// タグなしに置く — cmd/querycop の retention runner (タグなし) が community
// ビルドでも interface 経由で参照できるようにするため。
type PruneResult struct {
	Scanned     int  // parsed entries seen
	Pruned      int  // entries dropped (older than cutoff)
	Kept        int  // parsed entries kept
	Unparseable int  // raw lines kept verbatim (fail-safe)
	Rewritten   bool // whether the file was rewritten
}

// TruncateQuery はクエリ文字列を最大maxLen文字に切り詰める。
func TruncateQuery(q string, maxLen int) string {
	if len(q) <= maxLen {
		return q
	}
	return q[:maxLen]
}
