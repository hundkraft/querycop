package proxy

import (
	"strings"
	"sync"
	"testing"
	"time"
)

// TestPendingMax_RejectsBeyondLimit は pending map が上限に達したら
// 新規 destructive クエリが fail-closed で reject されることを確認する。
func TestPendingMax_RejectsBeyondLimit(t *testing.T) {
	const max = 3
	interceptor := NewApprovalInterceptor(5*time.Second, WithPendingMax(max))

	query := []byte("UPDATE users SET name='x' WHERE id=?")

	// max 件だけは accept されて pending 行きになる
	var wg sync.WaitGroup
	for i := 0; i < max; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			// timeout で自然終了するまで待つ
			_, _ = interceptor.OnClientToServer(query)
		}()
	}

	// pending に max 件入るのを待つ
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if len(interceptor.ListPending()) >= max {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if got := len(interceptor.ListPending()); got != max {
		t.Fatalf("expected %d pending, got %d", max, got)
	}

	// (max+1) 番目は即座に reject されるはず
	start := time.Now()
	_, err := interceptor.OnClientToServer(query)
	dur := time.Since(start)

	if err == nil {
		t.Fatalf("expected error when pending map full, got nil")
	}
	if !strings.Contains(err.Error(), "queue full") {
		t.Errorf("expected queue full error, got %v", err)
	}
	if dur > 1*time.Second {
		t.Errorf("expected immediate rejection, took %v", dur)
	}

	// 既存 pending は reject されて goroutine が終わる
	for _, p := range interceptor.ListPending() {
		_ = interceptor.Reject(p.ID)
	}
	wg.Wait()
}

// TestPendingMax_DefaultAppliedWhenZero は WithPendingMax(0) や 未指定時に
// DefaultPendingMax が適用されることを確認する。
func TestPendingMax_DefaultAppliedWhenZero(t *testing.T) {
	interceptor := NewApprovalInterceptor(1 * time.Second)
	if interceptor.pendingMax != 0 {
		// option 未指定時は 0 のまま、enforcement 時に Default に昇格
		t.Errorf("expected pendingMax to be unset (0), got %d", interceptor.pendingMax)
	}

	// WithPendingMax(0) も Default を使う（負値は無視）
	interceptor2 := NewApprovalInterceptor(1*time.Second, WithPendingMax(0), WithPendingMax(-5))
	if interceptor2.pendingMax != 0 {
		t.Errorf("expected zero/negative to be ignored, got %d", interceptor2.pendingMax)
	}
}

// TestPendingMax_ReapStaleFreesSlot は reap によって stale な pending が消え、
// 新規 pending の投入が再度可能になることを確認する。
func TestPendingMax_ReapStaleFreesSlot(t *testing.T) {
	// timeout を短くし、reapStalePendingLocked の cutoff (2 * timeout) を小さくする
	interceptor := NewApprovalInterceptor(50*time.Millisecond, WithPendingMax(2))

	// stale な entry を 2 つ手動で仕込む（通常フローでは起きないが、goroutine leak を想定）
	interceptor.mu.Lock()
	interceptor.pending["stale-1"] = &PendingRequest{
		ID:        "stale-1",
		CreatedAt: time.Now().Add(-1 * time.Second), // 2 * timeout (100ms) よりはるかに古い
		resultCh:  make(chan bool, 1),
	}
	interceptor.pending["stale-2"] = &PendingRequest{
		ID:        "stale-2",
		CreatedAt: time.Now().Add(-1 * time.Second),
		resultCh:  make(chan bool, 1),
	}
	interceptor.mu.Unlock()

	// 新規 destructive クエリを送ると、事前に reap が走って枠が空くはず
	query := []byte("DELETE FROM t WHERE id=1")
	done := make(chan error, 1)
	go func() {
		_, err := interceptor.OnClientToServer(query)
		done <- err
	}()

	// pending に入ったことを確認
	deadline := time.Now().Add(500 * time.Millisecond)
	found := false
	for time.Now().Before(deadline) {
		pending := interceptor.ListPending()
		if len(pending) == 1 {
			found = true
			// 承認して goroutine を解放
			interceptor.Approve(pending[0].ID)
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !found {
		t.Fatalf("expected stale entries to be reaped and new pending to be accepted")
	}

	<-done

	// stale entries は消えているはず
	interceptor.mu.RLock()
	_, stale1 := interceptor.pending["stale-1"]
	_, stale2 := interceptor.pending["stale-2"]
	interceptor.mu.RUnlock()
	if stale1 || stale2 {
		t.Errorf("expected stale entries to be reaped, got stale1=%v stale2=%v", stale1, stale2)
	}
}

// TestReapStalePending_ExportedAPI は ReapStalePending() が外部から呼べることを確認する。
func TestReapStalePending_ExportedAPI(t *testing.T) {
	interceptor := NewApprovalInterceptor(50 * time.Millisecond)

	interceptor.mu.Lock()
	interceptor.pending["old"] = &PendingRequest{
		ID:        "old",
		CreatedAt: time.Now().Add(-1 * time.Hour),
		resultCh:  make(chan bool, 1),
	}
	interceptor.pending["fresh"] = &PendingRequest{
		ID:        "fresh",
		CreatedAt: time.Now(),
		resultCh:  make(chan bool, 1),
	}
	interceptor.mu.Unlock()

	interceptor.ReapStalePending()

	interceptor.mu.RLock()
	defer interceptor.mu.RUnlock()
	if _, ok := interceptor.pending["old"]; ok {
		t.Errorf("expected stale 'old' to be reaped")
	}
	if _, ok := interceptor.pending["fresh"]; !ok {
		t.Errorf("expected fresh entry to remain")
	}
}
