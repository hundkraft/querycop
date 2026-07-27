package ratelimit

import (
	"sync"
	"testing"
	"time"
)

func TestAllow_WithinBurst(t *testing.T) {
	l := New(Config{
		RequestsPerSecond: 10,
		BurstSize:         5,
		BlockDuration:     1 * time.Second,
	})

	// バースト内のリクエストは全て許可される
	for i := 0; i < 5; i++ {
		if !l.Allow("client1") {
			t.Fatalf("request %d should be allowed within burst", i+1)
		}
	}
}

func TestAllow_ExceedBurstBlocks(t *testing.T) {
	l := New(Config{
		RequestsPerSecond: 10,
		BurstSize:         3,
		BlockDuration:     1 * time.Second,
	})

	// バースト分を消費
	for i := 0; i < 3; i++ {
		if !l.Allow("client1") {
			t.Fatalf("request %d should be allowed", i+1)
		}
	}

	// 超過 -> ブロック
	if l.Allow("client1") {
		t.Fatal("request exceeding burst should be blocked")
	}
}

func TestIsBlocked(t *testing.T) {
	l := New(Config{
		RequestsPerSecond: 10,
		BurstSize:         1,
		BlockDuration:     1 * time.Second,
	})

	if l.IsBlocked("client1") {
		t.Fatal("should not be blocked before any request")
	}

	l.Allow("client1") // 1トークン消費
	l.Allow("client1") // トークン不足 -> ブロック

	if !l.IsBlocked("client1") {
		t.Fatal("should be blocked after exceeding limit")
	}
}

func TestBlockDuration_AutoRelease(t *testing.T) {
	now := time.Now()
	l := New(Config{
		RequestsPerSecond: 10,
		BurstSize:         1,
		BlockDuration:     100 * time.Millisecond,
	})
	l.nowFunc = func() time.Time { return now }

	l.Allow("client1") // 消費
	l.Allow("client1") // ブロック

	if !l.IsBlocked("client1") {
		t.Fatal("should be blocked")
	}

	// ブロック期間経過をシミュレート
	now = now.Add(200 * time.Millisecond)

	if l.IsBlocked("client1") {
		t.Fatal("should be unblocked after block duration")
	}

	// 再度Allow可能（トークンがリセットされる）
	if !l.Allow("client1") {
		t.Fatal("should be allowed after block duration expires")
	}
}

func TestMultipleKeys_Independent(t *testing.T) {
	l := New(Config{
		RequestsPerSecond: 10,
		BurstSize:         2,
		BlockDuration:     1 * time.Second,
	})

	// client1のバーストを消費してブロック
	l.Allow("client1")
	l.Allow("client1")
	l.Allow("client1") // ブロック

	if !l.IsBlocked("client1") {
		t.Fatal("client1 should be blocked")
	}

	// client2は独立して許可される
	if !l.Allow("client2") {
		t.Fatal("client2 should be allowed independently")
	}

	if l.IsBlocked("client2") {
		t.Fatal("client2 should not be blocked")
	}
}

func TestActiveKeys(t *testing.T) {
	l := New(Config{
		RequestsPerSecond: 10,
		BurstSize:         5,
		BlockDuration:     1 * time.Second,
	})

	if l.ActiveKeys() != 0 {
		t.Fatalf("expected 0 active keys, got %d", l.ActiveKeys())
	}

	l.Allow("a")
	l.Allow("b")
	l.Allow("c")

	if l.ActiveKeys() != 3 {
		t.Fatalf("expected 3 active keys, got %d", l.ActiveKeys())
	}
}

func TestConcurrentSafety(t *testing.T) {
	l := New(Config{
		RequestsPerSecond: 1000,
		BurstSize:         100,
		BlockDuration:     1 * time.Second,
	})

	var wg sync.WaitGroup
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				l.Allow("shared-key")
			}
		}()
	}
	wg.Wait()

	// パニックせずに完了すればOK
	_ = l.IsBlocked("shared-key")
	_ = l.ActiveKeys()
}

func TestLimiter_Stop(t *testing.T) {
	l := New(Config{
		RequestsPerSecond: 10,
		BurstSize:         5,
		BlockDuration:     1 * time.Second,
	})

	// Stop should not panic and should be idempotent
	l.Stop()
	l.Stop() // 二重呼び出しもパニックしない

	// stopCh が閉じていることを確認
	select {
	case <-l.stopCh:
		// OK: goroutine停止済み
	default:
		t.Fatal("stopCh should be closed after Stop()")
	}
}

func TestTokenReplenishment(t *testing.T) {
	now := time.Now()
	l := New(Config{
		RequestsPerSecond: 10,
		BurstSize:         2,
		BlockDuration:     50 * time.Millisecond,
	})
	l.nowFunc = func() time.Time { return now }

	// バースト消費
	l.Allow("client1")
	l.Allow("client1")
	// ブロック
	l.Allow("client1")

	// ブロック解除 + トークン補充をシミュレート
	now = now.Add(100 * time.Millisecond)

	// ブロック解除後はバーストサイズ分のトークンがリセットされる
	if !l.Allow("client1") {
		t.Fatal("should be allowed after block expires and tokens reset")
	}
}
