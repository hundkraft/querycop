package billing

import (
	"crypto/rand"
	"encoding/hex"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"
)

// UsageRecord は1回のAI呼び出しの使用記録。
type UsageRecord struct {
	Timestamp    time.Time `json:"timestamp"`
	Provider     string    `json:"provider"` // "openai", "anthropic", etc.
	Model        string    `json:"model"`
	InputTokens  int       `json:"input_tokens"`
	OutputTokens int       `json:"output_tokens"`
	TotalTokens  int       `json:"total_tokens"`
	QueryHash    string    `json:"query_hash"` // クエリのSHA256ハッシュ（プライバシー）
	Tenant       string    `json:"tenant"`     // BYOK時のテナント識別子

	// IdempotencyKey はこの「コール」固有の nonce。Stripe meter event の
	// Idempotency-Key 生成に混ぜることで、同一分・同一トークン数の正当な別コール
	// が衝突して課金が過少になる事象（idempotency collision）を防ぐ。
	//
	// 真のリトライべき等性が必要なら、同じ record（= 同じ IdempotencyKey）を
	// 再投入すれば従来通り重複排除される。空の場合は従来挙動（nonce 無しで
	// 安定キー生成）にフォールバックする。
	IdempotencyKey string `json:"idempotency_key,omitempty"`
}

// NewIdempotencyKey はコール固有の nonce を crypto/rand で生成する（16 バイト=
// 128bit の hex）。UsageRecord.IdempotencyKey に詰めて使う。
//
// 乱数取得に失敗した場合のみ、衝突回避を最低限担保するため nanosecond
// タイムスタンプ由来の値にフォールバックする（fail-open で重複課金より、
// 衝突しにくい一意値を優先）。
func NewIdempotencyKey() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		// crypto/rand が失敗するのは極めて稀。衝突を避けるため時刻由来の
		// 一意値で代替する。
		return "t" + hex.EncodeToString([]byte(time.Now().UTC().Format("20060102150405.000000000")))
	}
	return hex.EncodeToString(b[:])
}

// UsageSummary は使用量の集計。
type UsageSummary struct {
	TotalCalls        int64     `json:"total_calls"`
	TotalInputTokens  int64     `json:"total_input_tokens"`
	TotalOutputTokens int64     `json:"total_output_tokens"`
	TotalTokens       int64     `json:"total_tokens"`
	EstimatedCostUSD  float64   `json:"estimated_cost_usd"`
	PeriodStart       time.Time `json:"period_start"`
	PeriodEnd         time.Time `json:"period_end"`
}

// Tracker はAI API使用量を追跡する。
type Tracker struct {
	mu      sync.RWMutex
	records []UsageRecord
	maxSize int

	// アトミックカウンタ（高速読み取り用）
	totalCalls        int64
	totalInputTokens  int64
	totalOutputTokens int64

	// Billing flush
	provider   BillingProvider // nilなら billing 無効
	customerID string
	flushCh    chan UsageRecord
	stopCh     chan struct{}
	stopOnce   sync.Once
}

// NewTracker は新しいTrackerを生成する。maxRecordsは保持する最大レコード数。
func NewTracker(maxRecords int) *Tracker {
	return &Tracker{
		records: make([]UsageRecord, 0),
		maxSize: maxRecords,
		stopCh:  make(chan struct{}),
	}
}

// EnableBilling は billing provider を設定し、async flush goroutine を開始する。
// bufferSize は flush channel のバッファサイズ。
func (t *Tracker) EnableBilling(provider BillingProvider, customerID string, bufferSize int) {
	if provider == nil {
		return
	}
	t.provider = provider
	t.customerID = customerID
	if bufferSize <= 0 {
		bufferSize = 1000
	}
	t.flushCh = make(chan UsageRecord, bufferSize)
	go t.flushLoop()
	slog.Info("billing enabled",
		slog.String("provider", provider.ProviderName()),
		slog.String("customer", customerID))
}

// flushLoop は billing flush goroutine。
// channel から usage record を受け取り、provider に送信する。
// 送信失敗は log して続行（fail-open: query path を止めない）。
func (t *Tracker) flushLoop() {
	for {
		select {
		case r, ok := <-t.flushCh:
			if !ok {
				return
			}
			if err := t.provider.ReportUsage(t.customerID, int64(r.TotalTokens), r.Timestamp, r.IdempotencyKey); err != nil {
				slog.Warn("billing flush failed",
					slog.String("error", err.Error()),
					slog.Int("tokens", r.TotalTokens))
			}
		case <-t.stopCh:
			// drain remaining
			for {
				select {
				case r := <-t.flushCh:
					t.provider.ReportUsage(t.customerID, int64(r.TotalTokens), r.Timestamp, r.IdempotencyKey)
				default:
					return
				}
			}
		}
	}
}

// Stop は flush goroutine を停止する。
func (t *Tracker) Stop() {
	t.stopOnce.Do(func() {
		close(t.stopCh)
		if t.flushCh != nil {
			// drain の時間を少し待つ
			time.Sleep(100 * time.Millisecond)
		}
	})
}

// Record は使用記録を追加する。
func (t *Tracker) Record(r UsageRecord) {
	if r.Timestamp.IsZero() {
		r.Timestamp = time.Now()
	}
	r.TotalTokens = r.InputTokens + r.OutputTokens

	atomic.AddInt64(&t.totalCalls, 1)
	atomic.AddInt64(&t.totalInputTokens, int64(r.InputTokens))
	atomic.AddInt64(&t.totalOutputTokens, int64(r.OutputTokens))

	t.mu.Lock()
	t.records = append(t.records, r)
	if len(t.records) > t.maxSize {
		newRecords := make([]UsageRecord, t.maxSize)
		copy(newRecords, t.records[len(t.records)-t.maxSize:])
		t.records = newRecords
	}
	t.mu.Unlock()

	// Billing flush channel に非同期送信（バッファフルなら drop: query path を止めない）
	if t.flushCh != nil {
		select {
		case t.flushCh <- r:
		default:
			slog.Warn("billing flush buffer full, dropping usage record")
		}
	}
}

// Summary は指定期間の使用量サマリーを返す。
func (t *Tracker) Summary(since, until time.Time) UsageSummary {
	t.mu.RLock()
	defer t.mu.RUnlock()

	var s UsageSummary
	s.PeriodStart = since
	s.PeriodEnd = until

	for _, r := range t.records {
		if !r.Timestamp.Before(since) && r.Timestamp.Before(until) {
			s.TotalCalls++
			s.TotalInputTokens += int64(r.InputTokens)
			s.TotalOutputTokens += int64(r.OutputTokens)
			s.TotalTokens += int64(r.TotalTokens)
		}
	}

	// 概算コスト（GPT-4o-mini基準: $0.15/1M input, $0.60/1M output）
	s.EstimatedCostUSD = float64(s.TotalInputTokens)*0.00000015 +
		float64(s.TotalOutputTokens)*0.0000006

	return s
}

// TotalCalls はトータル呼び出し回数を返す。
func (t *Tracker) TotalCalls() int64 {
	return atomic.LoadInt64(&t.totalCalls)
}

// TotalInputTokens はトータル入力トークン数を返す。
func (t *Tracker) TotalInputTokens() int64 {
	return atomic.LoadInt64(&t.totalInputTokens)
}

// TotalOutputTokens はトータル出力トークン数を返す。
func (t *Tracker) TotalOutputTokens() int64 {
	return atomic.LoadInt64(&t.totalOutputTokens)
}

// RecentRecords は直近N件の記録を返す。
func (t *Tracker) RecentRecords(n int) []UsageRecord {
	t.mu.RLock()
	defer t.mu.RUnlock()
	if n > len(t.records) {
		n = len(t.records)
	}
	result := make([]UsageRecord, n)
	copy(result, t.records[len(t.records)-n:])
	return result
}
