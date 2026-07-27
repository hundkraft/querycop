package api

import (
	"fmt"
	"sync"
	"testing"
	"time"
)

func TestSessionStore_SetGetDelete(t *testing.T) {
	s := newSessionStore(time.Minute, 0)

	if err := s.Set("tok1", sessionInfo{Expiry: time.Now().Unix() + 60, Role: "admin"}); err != nil {
		t.Fatalf("Set: %v", err)
	}
	info, ok := s.Get("tok1")
	if !ok {
		t.Fatal("expected tok1 to be found")
	}
	if info.Role != "admin" {
		t.Errorf("role = %q, want admin", info.Role)
	}

	s.Delete("tok1")
	if _, ok := s.Get("tok1"); ok {
		t.Error("expected tok1 to be gone after Delete")
	}
}

func TestSessionStore_ExpiredGetReturnsFalse(t *testing.T) {
	s := newSessionStore(time.Minute, 0)

	if err := s.Set("expired", sessionInfo{Expiry: time.Now().Unix() - 10, Role: "admin"}); err != nil {
		t.Fatalf("Set: %v", err)
	}
	if _, ok := s.Get("expired"); ok {
		t.Error("expected expired entry to return (false)")
	}
	// Get 呼び出しで lazy delete されるはず
	if n := s.Len(); n != 0 {
		t.Errorf("expected store to be empty after lazy-delete; got %d", n)
	}
}

func TestSessionStore_Pop(t *testing.T) {
	s := newSessionStore(time.Minute, 0)

	if err := s.Set("state-xyz", sessionInfo{Expiry: time.Now().Unix() + 600}); err != nil {
		t.Fatalf("Set: %v", err)
	}
	info, ok := s.Pop("state-xyz")
	if !ok {
		t.Fatal("expected Pop to return entry")
	}
	if info.Expiry == 0 {
		t.Error("expected non-zero expiry")
	}

	// 2 回目は取れない
	if _, ok := s.Pop("state-xyz"); ok {
		t.Error("expected second Pop to return false")
	}
}

func TestSessionStore_ReaperCleansExpired(t *testing.T) {
	s := newSessionStore(20*time.Millisecond, 0)

	now := time.Now().Unix()
	_ = s.Set("fresh", sessionInfo{Expiry: now + 3600})
	_ = s.Set("e1", sessionInfo{Expiry: now - 1})
	_ = s.Set("e2", sessionInfo{Expiry: now - 100})
	// 明示的に reapExpired を呼んでテスト (reaper goroutine に依存しない)
	removed := s.reapExpired(time.Now().Unix())
	if removed != 2 {
		t.Errorf("expected to reap 2 entries; got %d", removed)
	}
	if n := s.Len(); n != 1 {
		t.Errorf("expected 1 remaining; got %d", n)
	}
	if _, ok := s.Get("fresh"); !ok {
		t.Error("expected fresh entry to survive reap")
	}
}

func TestSessionStore_StartStopIdempotent(t *testing.T) {
	s := newSessionStore(10*time.Millisecond, 0)
	s.Start()
	s.Start() // 2 回目は no-op

	// entry を入れて reaper goroutine に削除させる
	_ = s.Set("will-expire", sessionInfo{Expiry: time.Now().Unix() - 1})

	// reaper が動くのを待つ
	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if s.Len() == 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if s.Len() != 0 {
		t.Error("expected reaper to clean expired entry")
	}

	s.Stop()
	s.Stop() // 2 回目は panic しないこと
}

func TestSessionStore_ConcurrentAccess(t *testing.T) {
	s := newSessionStore(time.Minute, 0)

	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			key := fmt.Sprintf("k-%d", i)
			_ = s.Set(key, sessionInfo{Expiry: time.Now().Unix() + 60})
			_, _ = s.Get(key)
			if i%2 == 0 {
				s.Delete(key)
			}
		}(i)
	}
	wg.Wait()

	// 10 エントリ残っているはず
	if n := s.Len(); n != 10 {
		t.Errorf("expected 10 remaining; got %d", n)
	}
}

// --- S-09: max-size tests ---

func TestSessionStore_MaxCap_RejectsNewWhenFull(t *testing.T) {
	s := newSessionStore(time.Minute, 3)
	exp := time.Now().Unix() + 3600
	for i := 0; i < 3; i++ {
		if err := s.Set(fmt.Sprintf("tok-%d", i), sessionInfo{Expiry: exp, Role: "admin"}); err != nil {
			t.Fatalf("Set %d: %v", i, err)
		}
	}
	err := s.Set("tok-overflow", sessionInfo{Expiry: exp})
	if err != ErrSessionStoreFull {
		t.Errorf("expected ErrSessionStoreFull, got %v", err)
	}
	if s.Len() != 3 {
		t.Errorf("expected size=3, got %d", s.Len())
	}
}

func TestSessionStore_MaxCap_ReapsExpiredOnOverflow(t *testing.T) {
	s := newSessionStore(time.Minute, 3)
	now := time.Now().Unix()
	// 2 expired + 1 live
	_ = s.Set("exp-1", sessionInfo{Expiry: now - 100})
	_ = s.Set("exp-2", sessionInfo{Expiry: now - 50})
	_ = s.Set("live", sessionInfo{Expiry: now + 3600})

	// 4つ目は reap 後に入る
	if err := s.Set("new", sessionInfo{Expiry: now + 3600}); err != nil {
		t.Errorf("expected new session to fit after reap, got %v", err)
	}
	if _, ok := s.Get("new"); !ok {
		t.Errorf("expected 'new' session to be stored")
	}
	// expired は削除されている
	s.mu.RLock()
	_, e1 := s.entries["exp-1"]
	_, e2 := s.entries["exp-2"]
	s.mu.RUnlock()
	if e1 || e2 {
		t.Errorf("expected expired sessions to be reaped, got e1=%v e2=%v", e1, e2)
	}
}

func TestSessionStore_UpdateExisting_DoesNotCountAgainstCap(t *testing.T) {
	s := newSessionStore(time.Minute, 2)
	exp := time.Now().Unix() + 3600
	_ = s.Set("a", sessionInfo{Expiry: exp})
	_ = s.Set("b", sessionInfo{Expiry: exp})

	// 既存 token の更新は cap に到達していても通る
	if err := s.Set("a", sessionInfo{Expiry: exp + 1000, Role: "senior_dev"}); err != nil {
		t.Errorf("expected existing token update to succeed, got %v", err)
	}
	info, ok := s.Get("a")
	if !ok || info.Role != "senior_dev" {
		t.Errorf("expected role updated to senior_dev, got %+v", info)
	}
}

func TestSessionStore_DefaultMaxWhenZero(t *testing.T) {
	s := newSessionStore(time.Minute, 0)
	if s.max != DefaultSessionMax {
		t.Errorf("expected DefaultSessionMax (%d), got %d", DefaultSessionMax, s.max)
	}
	s2 := newSessionStore(time.Minute, -5)
	if s2.max != DefaultSessionMax {
		t.Errorf("expected DefaultSessionMax for negative, got %d", s2.max)
	}
}

// TestHandler_AdminSessionMax_LoginRejectedWhenFull は sessionStore 単体レベルで
// max 到達時の挙動を確認する (Handler 経由の 503 写像は handler_test.go 側)。
func TestHandler_AdminSessionMax_LoginRejectedWhenFull(t *testing.T) {
	store := newSessionStore(time.Minute, 1)
	exp := time.Now().Unix() + 3600
	if err := store.Set("first", sessionInfo{Expiry: exp, Role: "admin"}); err != nil {
		t.Fatalf("first Set: %v", err)
	}
	err := store.Set("second", sessionInfo{Expiry: exp, Role: "admin"})
	if err != ErrSessionStoreFull {
		t.Errorf("expected ErrSessionStoreFull, got %v", err)
	}
}
