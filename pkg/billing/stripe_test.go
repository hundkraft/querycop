package billing

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// --- Stripe real provider tests ---

func TestStripeMeterProvider_ReportUsage_Success(t *testing.T) {
	var receivedAuth string
	var receivedIdempotency string
	var receivedBody string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedAuth = r.Header.Get("Authorization")
		receivedIdempotency = r.Header.Get("Idempotency-Key")
		body := make([]byte, 4096)
		n, _ := r.Body.Read(body)
		receivedBody = string(body[:n])
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"id":"evt_123"}`))
	}))
	defer server.Close()

	p := NewStripeMeterProvider("sk_test_key", "meter-ai-tokens")
	p.endpoint = server.URL

	err := p.ReportUsage("cus_123", 5000, time.Now(), "nonce-1")
	if err != nil {
		t.Fatalf("ReportUsage failed: %v", err)
	}

	// Auth header
	if receivedAuth != "Bearer sk_test_key" {
		t.Errorf("Auth = %q, want %q", receivedAuth, "Bearer sk_test_key")
	}

	// Idempotency key present
	if receivedIdempotency == "" {
		t.Error("Idempotency-Key should not be empty")
	}

	// Body contains meter event data
	if !strings.Contains(receivedBody, "meter-ai-tokens") {
		t.Errorf("body should contain meter ID, got: %s", receivedBody)
	}
	if !strings.Contains(receivedBody, "cus_123") {
		t.Errorf("body should contain customer ID, got: %s", receivedBody)
	}
	if !strings.Contains(receivedBody, "5000") {
		t.Errorf("body should contain quantity, got: %s", receivedBody)
	}

	// Report count
	if p.ReportCount() != 1 {
		t.Errorf("ReportCount = %d, want 1", p.ReportCount())
	}
}

func TestStripeMeterProvider_ReportUsage_ServerError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer server.Close()

	p := NewStripeMeterProvider("sk_test", "meter-123")
	p.endpoint = server.URL

	err := p.ReportUsage("cus_123", 1000, time.Now(), "nonce-err")
	if err == nil {
		t.Fatal("expected error for 500 response")
	}
	if !strings.Contains(err.Error(), "500") {
		t.Errorf("error should mention 500, got: %v", err)
	}

	// Should not count failed reports
	if p.ReportCount() != 0 {
		t.Errorf("ReportCount = %d, want 0 for failed report", p.ReportCount())
	}
}

// TestStripeMeterProvider_IdempotencyKey_Stable は nonce が空のときの
// 従来挙動（安定キー = 真のリトライべき等性）を検証する。
func TestStripeMeterProvider_IdempotencyKey_Stable(t *testing.T) {
	ts := time.Date(2024, 1, 1, 12, 0, 0, 0, time.UTC)

	// nonce 空 → 従来挙動（customer+meter+bucket+quantity だけの安定キー）
	key1 := generateIdempotencyKey("cus_1", "meter-1", 100, ts, "")
	key2 := generateIdempotencyKey("cus_1", "meter-1", 100, ts, "")
	key3 := generateIdempotencyKey("cus_1", "meter-1", 100, ts.Add(30*time.Second), "") // same minute bucket

	if key1 != key2 {
		t.Error("same inputs (empty nonce) should produce same key")
	}
	if key1 != key3 {
		t.Error("same minute bucket (empty nonce) should produce same key")
	}

	// Different customer → different key
	key4 := generateIdempotencyKey("cus_2", "meter-1", 100, ts, "")
	if key1 == key4 {
		t.Error("different customer should produce different key")
	}

	// 同じ nonce を再投入すれば真のリトライとして同一キー（重複排除される）
	keyRetry1 := generateIdempotencyKey("cus_1", "meter-1", 100, ts, "fixed-nonce")
	keyRetry2 := generateIdempotencyKey("cus_1", "meter-1", 100, ts, "fixed-nonce")
	if keyRetry1 != keyRetry2 {
		t.Error("same nonce (true retry) should produce same key")
	}
}

// TestStripeMeterProvider_IdempotencyKey_NoncePreventsCollision は本修正の核心:
// customer/meter/quantity/分bucket が全て同一でも、別 nonce なら別キーになり、
// 正当な別コールが衝突して課金が過少になる事象を防ぐことを検証する。
func TestStripeMeterProvider_IdempotencyKey_NoncePreventsCollision(t *testing.T) {
	ts := time.Date(2024, 1, 1, 12, 0, 30, 0, time.UTC)

	keyA := generateIdempotencyKey("cus_1", "meter-1", 100, ts, "call-a")
	keyB := generateIdempotencyKey("cus_1", "meter-1", 100, ts, "call-b")

	if keyA == keyB {
		t.Errorf("distinct nonces must yield distinct keys to avoid undercharging; both = %q", keyA)
	}

	// nonce ありとなしも別キーであること（移行期に混在しても衝突しない）
	keyNone := generateIdempotencyKey("cus_1", "meter-1", 100, ts, "")
	if keyA == keyNone {
		t.Error("nonced key should differ from empty-nonce key")
	}
}

// TestNewIdempotencyKey_Unique は crypto/rand 由来の nonce が
// 連続呼び出しで一意になることを確認する。
func TestNewIdempotencyKey_Unique(t *testing.T) {
	seen := make(map[string]struct{})
	const n = 1000
	for i := 0; i < n; i++ {
		k := NewIdempotencyKey()
		if k == "" {
			t.Fatal("NewIdempotencyKey returned empty string")
		}
		if _, dup := seen[k]; dup {
			t.Fatalf("NewIdempotencyKey produced duplicate: %q", k)
		}
		seen[k] = struct{}{}
	}
	if len(seen) != n {
		t.Errorf("expected %d unique keys, got %d", n, len(seen))
	}
}

func TestStripeMeterProvider_ProviderName(t *testing.T) {
	p := NewStripeMeterProvider("sk_test", "meter-ai")
	if !strings.Contains(p.ProviderName(), "meter-ai") {
		t.Errorf("ProviderName = %q", p.ProviderName())
	}
}

// --- Log provider tests ---

func TestLogBillingProvider_ReportUsage(t *testing.T) {
	p := &LogBillingProvider{}
	err := p.ReportUsage("cus_test", 1000, time.Now(), "nonce-log")
	if err != nil {
		t.Errorf("ReportUsage returned error: %v", err)
	}
	if p.ReportCount() != 1 {
		t.Errorf("ReportCount = %d, want 1", p.ReportCount())
	}
}

func TestLogBillingProvider_ProviderName(t *testing.T) {
	p := &LogBillingProvider{}
	if p.ProviderName() != "log" {
		t.Errorf("ProviderName = %q, want %q", p.ProviderName(), "log")
	}
}

// --- Nop provider tests ---

func TestNopBillingProvider(t *testing.T) {
	p := &NopBillingProvider{}
	if err := p.ReportUsage("cus", 100, time.Now(), "nonce-nop"); err != nil {
		t.Errorf("unexpected error: %v", err)
	}
	if p.ProviderName() != "none" {
		t.Errorf("ProviderName = %q", p.ProviderName())
	}
}

// --- Interface compliance ---

func TestBillingProviderInterface(t *testing.T) {
	var _ BillingProvider = &StripeMeterProvider{}
	var _ BillingProvider = &LogBillingProvider{}
	var _ BillingProvider = &NopBillingProvider{}
}

// --- Tracker billing integration ---

func TestTracker_BillingFlush(t *testing.T) {
	p := &LogBillingProvider{}
	tracker := NewTracker(100)
	tracker.EnableBilling(p, "cus_test", 10)
	defer tracker.Stop()

	tracker.Record(UsageRecord{
		Provider:     "openai",
		Model:        "gpt-4o-mini",
		InputTokens:  100,
		OutputTokens: 50,
	})

	// Flush goroutine に時間を与える
	time.Sleep(100 * time.Millisecond)

	if p.ReportCount() != 1 {
		t.Errorf("expected 1 billing report, got %d", p.ReportCount())
	}
}

func TestTracker_NoBilling(t *testing.T) {
	tracker := NewTracker(100)
	// billing 未設定でも panic しない
	tracker.Record(UsageRecord{
		Provider:     "openai",
		InputTokens:  100,
		OutputTokens: 50,
	})
	if tracker.TotalCalls() != 1 {
		t.Errorf("TotalCalls = %d, want 1", tracker.TotalCalls())
	}
}

func TestTracker_StripeMock_Integration(t *testing.T) {
	var received []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := make([]byte, 4096)
		n, _ := r.Body.Read(body)
		received = append(received, string(body[:n]))
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{}`))
	}))
	defer server.Close()

	p := NewStripeMeterProvider("sk_test", "meter-ai")
	p.endpoint = server.URL

	tracker := NewTracker(100)
	tracker.EnableBilling(p, "cus_integration", 10)
	defer tracker.Stop()

	tracker.Record(UsageRecord{
		Provider:     "anthropic",
		Model:        "claude-3",
		InputTokens:  200,
		OutputTokens: 100,
	})

	time.Sleep(200 * time.Millisecond)

	if len(received) != 1 {
		t.Fatalf("expected 1 stripe request, got %d", len(received))
	}
	if !strings.Contains(received[0], "cus_integration") {
		t.Errorf("stripe request should contain customer ID")
	}
}

// TestTracker_NonceFlowsToStripe は UsageRecord.IdempotencyKey が flush 経由で
// Stripe の Idempotency-Key ヘッダーに反映され、同一トークン数・同一分の正当な
// 別コール（別 nonce）が衝突せず別キーで送られることを end-to-end で検証する。
// これが本修正（idempotency collision → 過少課金）の回帰テスト。
func TestTracker_NonceFlowsToStripe(t *testing.T) {
	var mu sync.Mutex
	var keys []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		keys = append(keys, r.Header.Get("Idempotency-Key"))
		mu.Unlock()
		io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{}`))
	}))
	defer server.Close()

	p := NewStripeMeterProvider("sk_test", "meter-ai")
	p.endpoint = server.URL

	tracker := NewTracker(100)
	tracker.EnableBilling(p, "cus_collide", 10)
	defer tracker.Stop()

	// 同一 customer / model / token 数 / 同一分の 2 回コール（決定論的トークン推定を
	// 模倣）。別 nonce を付与しているので衝突してはならない。
	ts := time.Now()
	rec := func(nonce string) UsageRecord {
		return UsageRecord{
			Provider:       "openai",
			Model:          "gpt-4o-mini",
			InputTokens:    100,
			OutputTokens:   50,
			Timestamp:      ts,
			IdempotencyKey: nonce,
		}
	}
	tracker.Record(rec("call-1"))
	tracker.Record(rec("call-2"))

	time.Sleep(200 * time.Millisecond)

	mu.Lock()
	defer mu.Unlock()
	if len(keys) != 2 {
		t.Fatalf("expected 2 stripe requests, got %d", len(keys))
	}
	if keys[0] == keys[1] {
		t.Errorf("distinct calls must produce distinct Idempotency-Key headers, both = %q", keys[0])
	}
	for i, k := range keys {
		if k == "" {
			t.Errorf("Idempotency-Key[%d] should not be empty", i)
		}
	}
}

// Ensure unused import is satisfied
var _ = json.Marshal
