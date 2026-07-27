package proxy

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

// hangingStateStore は SetPending / DeletePending / AcquireLock / Publish などが
// ctx.Done() を尊重して即時 cancel される実装。R-03 の context 伝搬テストで使用。
type hangingStateStore struct {
	// ホールドする時間 (ctx.Done() より前にこれを返す場合はテスト失敗を意味する)
	delay time.Duration

	// 各 op の呼び出し回数
	setCalls    atomic.Int32
	getCalls    atomic.Int32
	delCalls    atomic.Int32
	pubCalls    atomic.Int32
	subCalls    atomic.Int32
	lockCalls   atomic.Int32
	unlockCalls atomic.Int32

	// 各 op が ctx 経由で cancel されたか
	canceledOps atomic.Int32
}

func (h *hangingStateStore) wait(ctx context.Context) error {
	select {
	case <-time.After(h.delay):
		return nil
	case <-ctx.Done():
		h.canceledOps.Add(1)
		return ctx.Err()
	}
}

func (h *hangingStateStore) SetPending(ctx context.Context, id string, data []byte, ttl time.Duration) error {
	h.setCalls.Add(1)
	return h.wait(ctx)
}
func (h *hangingStateStore) GetPending(ctx context.Context, id string) ([]byte, error) {
	h.getCalls.Add(1)
	if err := h.wait(ctx); err != nil {
		return nil, err
	}
	return nil, errors.New("not found")
}
func (h *hangingStateStore) DeletePending(ctx context.Context, id string) error {
	h.delCalls.Add(1)
	return h.wait(ctx)
}
func (h *hangingStateStore) ListPending(ctx context.Context) (map[string][]byte, error) {
	if err := h.wait(ctx); err != nil {
		return nil, err
	}
	return map[string][]byte{}, nil
}
func (h *hangingStateStore) SetBreakGlass(ctx context.Context, data []byte, ttl time.Duration) error {
	return h.wait(ctx)
}
func (h *hangingStateStore) GetBreakGlass(ctx context.Context) ([]byte, bool, error) {
	if err := h.wait(ctx); err != nil {
		return nil, false, err
	}
	return nil, false, nil
}
func (h *hangingStateStore) DeleteBreakGlass(ctx context.Context) error {
	return h.wait(ctx)
}
func (h *hangingStateStore) AcquireLock(ctx context.Context, key string, ttl time.Duration) (bool, error) {
	h.lockCalls.Add(1)
	if err := h.wait(ctx); err != nil {
		return false, err
	}
	return true, nil
}
func (h *hangingStateStore) ReleaseLock(ctx context.Context, key string) error {
	h.unlockCalls.Add(1)
	return h.wait(ctx)
}
func (h *hangingStateStore) Publish(ctx context.Context, channel, message string) error {
	h.pubCalls.Add(1)
	return h.wait(ctx)
}
func (h *hangingStateStore) Subscribe(ctx context.Context, channel string) (<-chan string, func(), error) {
	h.subCalls.Add(1)
	if err := h.wait(ctx); err != nil {
		return nil, nil, err
	}
	ch := make(chan string)
	return ch, func() { close(ch) }, nil
}
func (h *hangingStateStore) Ping(ctx context.Context) error {
	return h.wait(ctx)
}
func (h *hangingStateStore) Close() error { return nil }

// R-03: stateOpContext が baseCtx を parent に持つこと
func TestStateOpContext_DerivesFromBaseCtx(t *testing.T) {
	a := NewApprovalInterceptor(5 * time.Second)
	c, cancel := a.stateOpContext()
	defer cancel()

	// baseCtx を cancel すれば child ctx もすぐ Done になる
	a.Shutdown()
	select {
	case <-c.Done():
		// OK
	case <-time.After(500 * time.Millisecond):
		t.Fatal("child ctx did not cancel after Shutdown")
	}
}

// R-03: stateOpContext は per-op timeout を強制する
func TestStateOpContext_AppliesTimeout(t *testing.T) {
	a := NewApprovalInterceptor(5 * time.Second)
	a.stateOpTimeout = 50 * time.Millisecond

	c, cancel := a.stateOpContext()
	defer cancel()

	select {
	case <-c.Done():
		// OK: timeout fired
	case <-time.After(500 * time.Millisecond):
		t.Fatal("ctx did not time out within 500ms despite 50ms stateOpTimeout")
	}
}

// R-03: Approve 中に Shutdown() が呼ばれた場合、Publish/AcquireLock 等が
// context.Background() で永続ブロックせず、cancel されること。
func TestApprove_HangingStore_CanceledByShutdown(t *testing.T) {
	store := &hangingStateStore{delay: 10 * time.Second}

	// 短い state op timeout で interceptor を作成
	a := NewApprovalInterceptor(5*time.Second, WithStateStore(store))
	a.stateOpTimeout = 200 * time.Millisecond

	// Approve は AcquireLock で待機 → stateOpTimeout で諦める or Shutdown で諦める
	done := make(chan error, 1)
	go func() {
		done <- a.Approve("nonexistent-id")
	}()

	// 100ms 待ってから Shutdown でキャンセル
	time.Sleep(100 * time.Millisecond)
	a.Shutdown()

	select {
	case err := <-done:
		// AcquireLock が canceled で false 返却 → Approve は "another node" エラー
		if err == nil {
			t.Fatal("expected error after shutdown")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Approve hung past Shutdown — context not propagated")
	}

	// 少なくとも 1回は cancel された
	if store.canceledOps.Load() == 0 {
		t.Errorf("expected at least one canceled op, got %d", store.canceledOps.Load())
	}
}

// R-03: Reject も同じ
func TestReject_HangingStore_CanceledByShutdown(t *testing.T) {
	store := &hangingStateStore{delay: 10 * time.Second}

	a := NewApprovalInterceptor(5*time.Second, WithStateStore(store))
	a.stateOpTimeout = 200 * time.Millisecond

	done := make(chan error, 1)
	go func() {
		done <- a.Reject("nonexistent-id")
	}()

	time.Sleep(100 * time.Millisecond)
	a.Shutdown()

	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected error after shutdown")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Reject hung past Shutdown")
	}

	if store.canceledOps.Load() == 0 {
		t.Errorf("expected at least one canceled op, got %d", store.canceledOps.Load())
	}
}

// Shutdown が二重呼び出しでも panic しないこと
func TestShutdown_Idempotent(t *testing.T) {
	a := NewApprovalInterceptor(5 * time.Second)
	a.Shutdown()
	a.Shutdown() // 二回目: must not panic
}

// 既存テストとの互換: stateStore 未設定なら Approve は通常通りエラー (not found)
// + Shutdown で baseCtx が cancel されても他の機能は影響しない。
func TestApprove_NoStateStore_AfterShutdown_StillReturns(t *testing.T) {
	a := NewApprovalInterceptor(5 * time.Second)
	a.Shutdown()
	// Approve 自体は (state store 未設定 + pending 無し) → "not found"
	err := a.Approve("nonexistent")
	if err == nil {
		t.Fatal("expected not-found error")
	}
}
