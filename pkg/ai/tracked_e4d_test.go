package ai

import (
	"errors"
	"testing"

	"github.com/hundkraft/querycop/pkg/license"
)

// captureAnalyzer counts AnalyzeSQL invocations and lets tests inject
// a fixed RiskReport / error so we can observe the path TrackedAnalyzer
// chose (inner vs static fallback).
type captureAnalyzer struct {
	calls  int
	report RiskReport
	err    error
}

func (c *captureAnalyzer) AnalyzeSQL(_ string) (RiskReport, error) {
	c.calls++
	return c.report, c.err
}

// TestTrackedAnalyzer_QuotaExhaustionDoesNotErrorOut is the canonical
// docs §7.4 pin: when the per-day cap is exhausted, AnalyzeSQL must
// NOT return an error. Proxy traffic must keep flowing — this is the
// invariant that makes the "static degrade" pattern correct.
func TestTrackedAnalyzer_QuotaExhaustionDoesNotErrorOut(t *testing.T) {
	inner := &captureAnalyzer{report: RiskReport{Score: 50}}
	static := &captureAnalyzer{report: RiskReport{Score: 30, Reason: "from static"}}

	tracked := NewTrackedAnalyzer(inner, nil, "openai", "gpt-4", "tenant1")
	tracked.SetQuotaTracker(NewQuotaTracker(license.NewAtomicProvider(communityStatus()))) // cap=100
	tracked.SetStaticFallback(static)

	// Exhaust quota.
	for i := 0; i < 100; i++ {
		if _, err := tracked.AnalyzeSQL("SELECT 1"); err != nil {
			t.Fatalf("call %d: unexpected error %v", i+1, err)
		}
	}

	// 101st: must NOT error, must hit static fallback.
	r, err := tracked.AnalyzeSQL("SELECT 2")
	if err != nil {
		t.Fatalf("post-exhaustion: error %v (proxy would block — §7.4 violation)", err)
	}
	if static.calls != 1 {
		t.Errorf("static.calls=%d, want 1 (fallback should fire on exhaustion)", static.calls)
	}
	if r.Score != 30 || r.Reason != "from static" {
		t.Errorf("post-exhaustion report=%+v, want from static (Score=30, Reason='from static')", r)
	}
}

// TestTrackedAnalyzer_QuotaExhaustionWithoutExplicitFallbackUsesStatic:
// M1-d (fail-open 排除). 旧実装は静的 fallback 未設定だと枯渇時 Score:0 を返し、
// 破壊的クエリすら全 auto-approve される fail-open だった。修正後は
// NewTrackedAnalyzer が既定 StaticAnalyzer を必ず入れるため、明示的な
// SetStaticFallback 無しでも枯渇時は rule-based scoring に degrade する。
//   - 破壊的クエリ (DELETE without WHERE) は高 score (>0) になる。
//   - エラーは返さない (§7.4: proxy traffic を止めない)。
func TestTrackedAnalyzer_QuotaExhaustionWithoutExplicitFallbackUsesStatic(t *testing.T) {
	inner := &captureAnalyzer{report: RiskReport{Score: 50}}

	tracked := NewTrackedAnalyzer(inner, nil, "openai", "gpt-4", "tenant1")
	tracked.SetQuotaTracker(NewQuotaTracker(license.NewAtomicProvider(communityStatus())))
	// no explicit SetStaticFallback — 既定 StaticAnalyzer が使われるはず

	for i := 0; i < 100; i++ {
		_, _ = tracked.AnalyzeSQL("SELECT 1")
	}

	// 破壊的クエリ: 枯渇後も Score:0 で素通りしてはならない (fail-open 排除)。
	r, err := tracked.AnalyzeSQL("DELETE FROM users")
	if err != nil {
		t.Fatalf("post-exhaustion: error %v (must be nil per §7.4)", err)
	}
	if r.Score == 0 {
		t.Fatalf("M1-d FAIL-OPEN: destructive query got Score:0 after quota exhaustion (must be non-zero via StaticAnalyzer)")
	}
	if r.Score < DefaultAutoApproveThreshold {
		t.Errorf("destructive static score=%d, want >= auto-approve threshold %d (so it does not auto-pass)", r.Score, DefaultAutoApproveThreshold)
	}
	// inner は枯渇後 1 回も呼ばれない (100 回で消費済み)。
	if inner.calls != 100 {
		t.Errorf("inner.calls=%d, want 100 (no inner call after exhaustion)", inner.calls)
	}
}

// TestTrackedAnalyzer_SetStaticFallbackNilRevertsToDefault: M1-d.
// SetStaticFallback(nil) は fallback を無効化せず既定 StaticAnalyzer に戻す。
func TestTrackedAnalyzer_SetStaticFallbackNilRevertsToDefault(t *testing.T) {
	inner := &captureAnalyzer{report: RiskReport{Score: 50}}

	tracked := NewTrackedAnalyzer(inner, nil, "openai", "gpt-4", "tenant1")
	tracked.SetQuotaTracker(NewQuotaTracker(license.NewAtomicProvider(communityStatus())))
	tracked.SetStaticFallback(nil) // 無効化したつもりでも既定へ戻る

	for i := 0; i < 100; i++ {
		_, _ = tracked.AnalyzeSQL("SELECT 1")
	}

	r, err := tracked.AnalyzeSQL("DROP TABLE users")
	if err != nil {
		t.Fatalf("post-exhaustion: error %v (must be nil)", err)
	}
	if r.Score == 0 {
		t.Fatalf("M1-d FAIL-OPEN: SetStaticFallback(nil) re-opened the fail-open hole (Score:0)")
	}
}

// TestTrackedAnalyzer_OnlyExternalCallsCountAgainstQuota: static
// fallback invocations must NOT increment the quota counter — the
// quota is a count of AI calls actually made, not of inbound queries.
func TestTrackedAnalyzer_OnlyExternalCallsCountAgainstQuota(t *testing.T) {
	inner := &captureAnalyzer{report: RiskReport{Score: 50}}
	static := &captureAnalyzer{report: RiskReport{Score: 30}}

	q := NewQuotaTracker(license.NewAtomicProvider(communityStatus()))
	tracked := NewTrackedAnalyzer(inner, nil, "openai", "gpt-4", "tenant1")
	tracked.SetQuotaTracker(q)
	tracked.SetStaticFallback(static)

	// Exhaust → 100 inner calls.
	for i := 0; i < 100; i++ {
		_, _ = tracked.AnalyzeSQL("SELECT 1")
	}
	if q.Used() != 100 || inner.calls != 100 {
		t.Fatalf("after exhaust: Used()=%d inner.calls=%d, want 100/100", q.Used(), inner.calls)
	}

	// 50 fallback calls — counter must stay at 100.
	for i := 0; i < 50; i++ {
		_, _ = tracked.AnalyzeSQL("SELECT 1")
	}
	if q.Used() != 100 {
		t.Errorf("Used()=%d, want 100 (fallback path must not increment)", q.Used())
	}
	if inner.calls != 100 {
		t.Errorf("inner.calls=%d, want 100 (no new inner invocations after exhaust)", inner.calls)
	}
	if static.calls != 50 {
		t.Errorf("static.calls=%d, want 50", static.calls)
	}
}

// TestTrackedAnalyzer_NoQuotaForwardsAlways: a TrackedAnalyzer with
// no quota wired must behave exactly like the legacy path — forward
// every call to inner, propagate inner errors. This protects existing
// callers (e.g. tests that don't set a quota tracker).
func TestTrackedAnalyzer_NoQuotaForwardsAlways(t *testing.T) {
	innerErr := errors.New("simulated inner error")
	inner := &captureAnalyzer{report: RiskReport{Score: 50}, err: innerErr}

	tracked := NewTrackedAnalyzer(inner, nil, "openai", "gpt-4", "tenant1")
	// no SetQuotaTracker / SetStaticFallback

	_, err := tracked.AnalyzeSQL("SELECT 1")
	if !errors.Is(err, innerErr) {
		t.Errorf("expected inner error to propagate, got %v", err)
	}
	if inner.calls != 1 {
		t.Errorf("inner.calls=%d, want 1", inner.calls)
	}
}

// TestTrackedAnalyzer_HeartbeatDowngradeStopsBehavior: §1.5 mandatory
// pattern. Pro start (5000 cap) → 100 inner calls fit → Provider.Set
// to Community (cap drops to 100, used==100) → next call hits static
// fallback, no error.
func TestTrackedAnalyzer_HeartbeatDowngradeStopsBehavior(t *testing.T) {
	inner := &captureAnalyzer{report: RiskReport{Score: 50}}
	static := &captureAnalyzer{report: RiskReport{Score: 30}}

	provider := license.NewAtomicProvider(proStatus()) // 5000/day
	q := NewQuotaTracker(provider)
	tracked := NewTrackedAnalyzer(inner, nil, "openai", "gpt-4", "tenant1")
	tracked.SetQuotaTracker(q)
	tracked.SetStaticFallback(static)

	// Pro: 100 inner calls all succeed.
	for i := 0; i < 100; i++ {
		r, err := tracked.AnalyzeSQL("SELECT 1")
		if err != nil {
			t.Fatalf("Pro call %d: error %v", i+1, err)
		}
		if r.Score != 50 {
			t.Errorf("Pro call %d: score=%d, want 50 (from inner)", i+1, r.Score)
		}
	}

	// Heartbeat downgrade.
	provider.Set(communityStatus())

	// Next call: cap=100 in Community, used==100 → fallback.
	r, err := tracked.AnalyzeSQL("SELECT 2")
	if err != nil {
		t.Fatalf("post-downgrade: error %v (must not error per §7.4)", err)
	}
	if r.Score != 30 {
		t.Errorf("post-downgrade: score=%d, want 30 (from static)", r.Score)
	}
	if inner.calls != 100 {
		t.Errorf("inner.calls=%d, want 100 (no new inner call after downgrade exhaustion)", inner.calls)
	}
}
