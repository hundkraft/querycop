package ai

import (
	"crypto/sha256"
	"fmt"

	"github.com/hundkraft/querycop/pkg/billing"
)

// TrackedAnalyzer はAnalyzerをラップし、使用量を記録するデコレータ。
//
// ENTITLEMENTS-4-D: also carries the optional QuotaTracker (per-day
// rate limit) and StaticAnalyzer (fallback when quota is exhausted).
// Both are optional — wiring is via Setters so existing callers of
// NewTrackedAnalyzer keep working unchanged.
//
// Hot path order:
//
//  1. Quota check (if wired). On exhaustion → static fallback and SKIP
//     the inner AI call + billing record.
//  2. Inner Analyzer call.
//  3. Billing record (if tracker wired).
//
// The contract is that AnalyzeSQL never returns an error solely
// because of license / quota state — proxy traffic must keep flowing
// per docs/entitlements.md §7.4.
type TrackedAnalyzer struct {
	inner    Analyzer
	tracker  *billing.Tracker // optional — billing wrap. nil ⇒ skip billing record.
	provider string
	model    string
	tenant   string

	// ENTITLEMENTS-4-D
	quota *QuotaTracker // optional. nil ⇒ no rate limiting.

	// staticFallback は quota 枯渇時に使う rule-based Analyzer。
	//
	// M1-d (fail-open 排除): 構造的に nil にならない。NewTrackedAnalyzer が必ず
	// StaticAnalyzer を入れ、SetStaticFallback(nil) も既定 StaticAnalyzer へ戻す。
	// これにより quota 枯渇時でも破壊的クエリは StaticAnalyzer で高 score になり、
	// 「staticFallback nil → Score:0 → 全 auto-approve」という fail-open が
	// 構造的に起きない (保守側に倒す)。
	staticFallback Analyzer
}

// NewTrackedAnalyzer は使用量トラッキング付きのAnalyzerを生成する。
//
// tracker may be nil — in that case billing records are skipped but
// the wrapper still functions (used when billing is disabled but
// the quota path still needs a host for QuotaTracker / StaticAnalyzer).
//
// M1-d: staticFallback は必ず非 nil で初期化する (既定 StaticAnalyzer)。quota が
// 後から SetQuotaTracker で wire された場合でも、枯渇時に Score:0 を返す fail-open
// は構造的に発生しない。
func NewTrackedAnalyzer(inner Analyzer, tracker *billing.Tracker, provider, model, tenant string) *TrackedAnalyzer {
	return &TrackedAnalyzer{
		inner:          inner,
		tracker:        tracker,
		provider:       provider,
		model:          model,
		tenant:         tenant,
		staticFallback: NewStaticAnalyzer(), // M1-d: 既定で必ず非 nil (fail-open 排除)
	}
}

// SetQuotaTracker installs a QuotaTracker. nil disables rate limiting.
// Concurrency note: callers should set this once at construction time
// (cmd/querycop/bootstrap.go) before AnalyzeSQL is hit by traffic.
func (t *TrackedAnalyzer) SetQuotaTracker(q *QuotaTracker) {
	t.quota = q
}

// SetStaticFallback installs a static rule-based Analyzer used when
// the quota is exhausted.
//
// M1-d: nil を渡しても fallback を無効化しない。nil の場合は既定の
// StaticAnalyzer に戻す。これにより「fallback nil → 枯渇時 Score:0 →
// 全 auto-approve」の fail-open を構造的に防ぐ。
func (t *TrackedAnalyzer) SetStaticFallback(a Analyzer) {
	if a == nil {
		a = NewStaticAnalyzer()
	}
	t.staticFallback = a
}

// AnalyzeSQL はSQL文のリスクを分析し、使用量を記録する。
//
// ENTITLEMENTS-4-D: per-call quota check happens BEFORE the external
// call. On exhaustion, static fallback (if wired) takes over and the
// billing record is intentionally skipped — only consumed external
// calls count against the quota AND against billing. This matches
// the user-visible promise of `ai_requests_per_day` (it's a count of
// AI calls, not of inbound queries).
func (t *TrackedAnalyzer) AnalyzeSQL(query string) (RiskReport, error) {
	// Quota gate. Only consume on the path that actually invokes the
	// external AI; if we're going to fall back, we do NOT consume.
	//
	// M1-d: 枯渇時は必ず staticFallback (既定 StaticAnalyzer、構造的に非 nil) に
	// 委譲する。破壊的クエリは StaticAnalyzer が高 score を返すため、quota 枯渇を
	// 突いた全 auto-approve (fail-open) は起きない。proxy traffic は止めない
	// (§7.4) が「無条件 pass」ではなく「rule-based scoring に degrade」する。
	if t.quota != nil && !t.quota.TryConsume() {
		if t.staticFallback == nil {
			// 防御的: NewTrackedAnalyzer / SetStaticFallback で常に非 nil に
			// なるはずだが、万一 nil でも fail-open しないよう即席で生成する。
			t.staticFallback = NewStaticAnalyzer()
		}
		return t.staticFallback.AnalyzeSQL(query)
	}

	// トークン数の概算（入力: クエリ文字数/4 + システムプロンプト、出力: 固定100）
	inputTokens := len(query)/4 + 200 // システムプロンプト分
	outputTokens := 100               // JSON出力概算

	report, err := t.inner.AnalyzeSQL(query)

	// 成功/失敗に関わらず使用量を記録（tracker が wire されている場合のみ）。
	if t.tracker != nil {
		hash := sha256.Sum256([]byte(query))
		t.tracker.Record(billing.UsageRecord{
			Provider:     t.provider,
			Model:        t.model,
			InputTokens:  inputTokens,
			OutputTokens: outputTokens,
			QueryHash:    fmt.Sprintf("%x", hash[:8]),
			Tenant:       t.tenant,
			// コール固有の nonce。トークン推定が決定論的（同一クエリ→同一
			// inputTokens/outputTokens）なため、これが無いと同一分内の正当な
			// 別コールが Stripe の Idempotency-Key 衝突で drop され課金が
			// 過少になる。crypto/rand 由来の一意値を付与して衝突を防ぐ。
			IdempotencyKey: billing.NewIdempotencyKey(),
		})
	}

	return report, err
}
