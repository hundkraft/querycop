package billing

import (
	"crypto/sha256"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"
)

// BillingProvider はメーター課金プロバイダーのインターフェース。
//
// nonce はコール固有の一意値（UsageRecord.IdempotencyKey 由来）。空でも良いが、
// 渡すと同一分・同一トークン数の正当な別コールが idempotency key 衝突で
// drop される事象（=過少課金）を防げる。同じ nonce を再投入すれば真のリトライ
// として重複排除される。
type BillingProvider interface {
	ReportUsage(customerID string, quantity int64, timestamp time.Time, nonce string) error
	ProviderName() string
}

// --- Stripe real provider ---

// StripeMeterProvider は Stripe Metered Billing の実装。
// v1/billing/meter_events エンドポイントに meter event を POST する。
type StripeMeterProvider struct {
	apiKey      string
	meterID     string
	endpoint    string
	httpClient  *http.Client
	reportCount int64
}

// NewStripeMeterProvider は新しい StripeMeterProvider を生成する。
func NewStripeMeterProvider(apiKey, meterID string) *StripeMeterProvider {
	return &StripeMeterProvider{
		apiKey:   apiKey,
		meterID:  meterID,
		endpoint: "https://api.stripe.com/v1/billing/meter_events",
		httpClient: &http.Client{
			Timeout: 10 * time.Second,
		},
	}
}

// ReportUsage は Stripe にメーターイベントを送信する。
// idempotency key を付与して重複課金を防止する。
func (s *StripeMeterProvider) ReportUsage(customerID string, quantity int64, timestamp time.Time, nonce string) error {
	// idempotency key: customer + meter + timestamp bucket (1分) + quantity + nonce
	idempotencyKey := generateIdempotencyKey(customerID, s.meterID, quantity, timestamp, nonce)

	// Stripe meter event payload (application/x-www-form-urlencoded)
	form := url.Values{}
	form.Set("event_name", s.meterID)
	form.Set("payload[stripe_customer_id]", customerID)
	form.Set("payload[value]", fmt.Sprintf("%d", quantity))
	form.Set("timestamp", fmt.Sprintf("%d", timestamp.Unix()))

	req, err := http.NewRequest("POST", s.endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return fmt.Errorf("billing: create request failed: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+s.apiKey)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Idempotency-Key", idempotencyKey)

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("billing: stripe request failed: %w", err)
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body) // drain body

	if resp.StatusCode >= 400 {
		return fmt.Errorf("billing: stripe returned status %d", resp.StatusCode)
	}

	atomic.AddInt64(&s.reportCount, 1)
	slog.Debug("billing: stripe meter event sent",
		slog.String("customer", customerID),
		slog.Int64("tokens", quantity),
		slog.String("meter", s.meterID))
	return nil
}

// ReportCount はReportUsageの成功回数を返す。
func (s *StripeMeterProvider) ReportCount() int64 {
	return atomic.LoadInt64(&s.reportCount)
}

// ProviderName はプロバイダー名を返す。
func (s *StripeMeterProvider) ProviderName() string {
	return fmt.Sprintf("stripe (meter: %s)", s.meterID)
}

// generateIdempotencyKey は idempotency key を生成する。
//
// 入力に nonce（コール固有の一意値）を含めることで、同一 customer + meter +
// 1分間 bucket + quantity の正当な「別コール」が衝突して 1 件に集約され、
// 課金が過少になる事象を防ぐ。
//
// nonce が空のときは従来挙動（customer + meter + bucket + quantity だけの
// 安定キー）にフォールバックする。これにより、同一 record（= 同一 nonce）の
// 再投入は真のリトライとして従来通り重複排除される。
func generateIdempotencyKey(customerID, meterID string, quantity int64, timestamp time.Time, nonce string) string {
	bucket := timestamp.Truncate(1 * time.Minute).Unix()
	input := fmt.Sprintf("%s:%s:%d:%d:%s", customerID, meterID, quantity, bucket, nonce)
	hash := sha256.Sum256([]byte(input))
	return fmt.Sprintf("%x", hash[:16])
}

// --- Log provider (dev/test) ---

// LogBillingProvider はログ出力のみのプロバイダー（開発用）。
type LogBillingProvider struct {
	reportCount int64
}

// ReportUsage は使用量をログに出力する。
func (l *LogBillingProvider) ReportUsage(customerID string, quantity int64, timestamp time.Time, nonce string) error {
	atomic.AddInt64(&l.reportCount, 1)
	slog.Info("billing usage",
		slog.String("customer", customerID),
		slog.Int64("tokens", quantity),
		slog.String("nonce", nonce),
		slog.Time("time", timestamp))
	return nil
}

// ReportCount は呼び出し回数を返す。
func (l *LogBillingProvider) ReportCount() int64 {
	return atomic.LoadInt64(&l.reportCount)
}

// ProviderName はプロバイダー名を返す。
func (l *LogBillingProvider) ProviderName() string {
	return "log"
}

// --- No-op provider ---

// NopBillingProvider は何もしないプロバイダー。
type NopBillingProvider struct{}

func (n *NopBillingProvider) ReportUsage(string, int64, time.Time, string) error { return nil }
func (n *NopBillingProvider) ProviderName() string                               { return "none" }
