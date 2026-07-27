package cluster

import (
	"context"
	"sync"
	"testing"
	"time"
)

func TestMemoryStore_PendingCRUD(t *testing.T) {
	store := NewMemoryStore()
	defer store.Close()
	ctx := context.Background()

	// Set
	data := []byte(`{"query":"DELETE FROM users"}`)
	if err := store.SetPending(ctx, "req-1", data, 5*time.Minute); err != nil {
		t.Fatalf("SetPending failed: %v", err)
	}

	// Get
	got, err := store.GetPending(ctx, "req-1")
	if err != nil {
		t.Fatalf("GetPending failed: %v", err)
	}
	if string(got) != string(data) {
		t.Fatalf("GetPending returned %q, want %q", got, data)
	}

	// List
	all, err := store.ListPending(ctx)
	if err != nil {
		t.Fatalf("ListPending failed: %v", err)
	}
	if len(all) != 1 {
		t.Fatalf("ListPending returned %d entries, want 1", len(all))
	}
	if string(all["req-1"]) != string(data) {
		t.Fatalf("ListPending data mismatch")
	}

	// Delete
	if err := store.DeletePending(ctx, "req-1"); err != nil {
		t.Fatalf("DeletePending failed: %v", err)
	}
	_, err = store.GetPending(ctx, "req-1")
	if err == nil {
		t.Fatal("GetPending should fail after delete")
	}
}

func TestMemoryStore_PendingNotFound(t *testing.T) {
	store := NewMemoryStore()
	defer store.Close()
	ctx := context.Background()

	_, err := store.GetPending(ctx, "nonexistent")
	if err == nil {
		t.Fatal("GetPending should fail for nonexistent key")
	}
}

func TestMemoryStore_BreakGlass(t *testing.T) {
	store := NewMemoryStore()
	defer store.Close()
	ctx := context.Background()

	// 未設定
	_, exists, err := store.GetBreakGlass(ctx)
	if err != nil {
		t.Fatalf("GetBreakGlass failed: %v", err)
	}
	if exists {
		t.Fatal("GetBreakGlass should return false when not set")
	}

	// Set
	bgData := []byte(`{"activated_by":"admin","reason":"incident"}`)
	if err := store.SetBreakGlass(ctx, bgData, 10*time.Minute); err != nil {
		t.Fatalf("SetBreakGlass failed: %v", err)
	}

	// Get
	got, exists, err := store.GetBreakGlass(ctx)
	if err != nil {
		t.Fatalf("GetBreakGlass failed: %v", err)
	}
	if !exists {
		t.Fatal("GetBreakGlass should return true after set")
	}
	if string(got) != string(bgData) {
		t.Fatalf("GetBreakGlass returned %q, want %q", got, bgData)
	}

	// Delete
	if err := store.DeleteBreakGlass(ctx); err != nil {
		t.Fatalf("DeleteBreakGlass failed: %v", err)
	}
	_, exists, err = store.GetBreakGlass(ctx)
	if err != nil {
		t.Fatalf("GetBreakGlass failed: %v", err)
	}
	if exists {
		t.Fatal("GetBreakGlass should return false after delete")
	}
}

func TestMemoryStore_TTLExpiry(t *testing.T) {
	store := NewMemoryStore()
	defer store.Close()
	ctx := context.Background()

	// Pending TTL
	if err := store.SetPending(ctx, "exp-1", []byte("data"), 1*time.Millisecond); err != nil {
		t.Fatalf("SetPending failed: %v", err)
	}
	time.Sleep(5 * time.Millisecond)
	_, err := store.GetPending(ctx, "exp-1")
	if err == nil {
		t.Fatal("GetPending should fail for expired entry")
	}

	// Expired entries should be cleaned from ListPending
	if err := store.SetPending(ctx, "exp-2", []byte("data2"), 1*time.Millisecond); err != nil {
		t.Fatalf("SetPending failed: %v", err)
	}
	time.Sleep(5 * time.Millisecond)
	all, err := store.ListPending(ctx)
	if err != nil {
		t.Fatalf("ListPending failed: %v", err)
	}
	if len(all) != 0 {
		t.Fatalf("ListPending should return 0 for expired entries, got %d", len(all))
	}

	// BreakGlass TTL
	if err := store.SetBreakGlass(ctx, []byte("bg"), 1*time.Millisecond); err != nil {
		t.Fatalf("SetBreakGlass failed: %v", err)
	}
	time.Sleep(5 * time.Millisecond)
	_, exists, err := store.GetBreakGlass(ctx)
	if err != nil {
		t.Fatalf("GetBreakGlass failed: %v", err)
	}
	if exists {
		t.Fatal("GetBreakGlass should return false for expired entry")
	}
}

func TestMemoryStore_AcquireReleaseLock(t *testing.T) {
	store := NewMemoryStore()
	defer store.Close()
	ctx := context.Background()

	// 初回取得: 成功
	acquired, err := store.AcquireLock(ctx, "approve:req-1", 5*time.Second)
	if err != nil {
		t.Fatalf("AcquireLock failed: %v", err)
	}
	if !acquired {
		t.Fatal("AcquireLock should succeed on first attempt")
	}

	// 二重取得: 失敗
	acquired, err = store.AcquireLock(ctx, "approve:req-1", 5*time.Second)
	if err != nil {
		t.Fatalf("AcquireLock failed: %v", err)
	}
	if acquired {
		t.Fatal("AcquireLock should fail when lock is held")
	}

	// 解放後に再取得: 成功
	if err := store.ReleaseLock(ctx, "approve:req-1"); err != nil {
		t.Fatalf("ReleaseLock failed: %v", err)
	}
	acquired, err = store.AcquireLock(ctx, "approve:req-1", 5*time.Second)
	if err != nil {
		t.Fatalf("AcquireLock failed: %v", err)
	}
	if !acquired {
		t.Fatal("AcquireLock should succeed after release")
	}
}

func TestMemoryStore_LockTTLExpiry(t *testing.T) {
	store := NewMemoryStore()
	defer store.Close()
	ctx := context.Background()

	acquired, err := store.AcquireLock(ctx, "lock-ttl", 1*time.Millisecond)
	if err != nil {
		t.Fatalf("AcquireLock failed: %v", err)
	}
	if !acquired {
		t.Fatal("AcquireLock should succeed")
	}

	time.Sleep(5 * time.Millisecond)

	// ロックが期限切れなので再取得可能
	acquired, err = store.AcquireLock(ctx, "lock-ttl", 5*time.Second)
	if err != nil {
		t.Fatalf("AcquireLock failed: %v", err)
	}
	if !acquired {
		t.Fatal("AcquireLock should succeed after lock TTL expiry")
	}
}

func TestMemoryStore_ConcurrentSafety(t *testing.T) {
	store := NewMemoryStore()
	defer store.Close()
	ctx := context.Background()

	const goroutines = 50
	var wg sync.WaitGroup
	wg.Add(goroutines)

	for i := 0; i < goroutines; i++ {
		go func(n int) {
			defer wg.Done()
			id := "concurrent-" + string(rune('A'+n%26))
			data := []byte("data")

			_ = store.SetPending(ctx, id, data, time.Minute)
			_, _ = store.GetPending(ctx, id)
			_, _ = store.ListPending(ctx)
			_ = store.DeletePending(ctx, id)

			_ = store.SetBreakGlass(ctx, data, time.Minute)
			_, _, _ = store.GetBreakGlass(ctx)
			_ = store.DeleteBreakGlass(ctx)

			_, _ = store.AcquireLock(ctx, id, time.Second)
			_ = store.ReleaseLock(ctx, id)

			_ = store.Ping(ctx)
		}(i)
	}

	wg.Wait()
}

func TestMemoryStore_ClosePreventsFurtherOps(t *testing.T) {
	store := NewMemoryStore()
	ctx := context.Background()

	if err := store.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}

	if err := store.SetPending(ctx, "x", []byte("d"), time.Minute); err == nil {
		t.Fatal("SetPending should fail after Close")
	}
	if _, err := store.GetPending(ctx, "x"); err == nil {
		t.Fatal("GetPending should fail after Close")
	}
	if err := store.Ping(ctx); err == nil {
		t.Fatal("Ping should fail after Close")
	}
}

func TestMemoryStore_Ping(t *testing.T) {
	store := NewMemoryStore()
	defer store.Close()
	ctx := context.Background()

	if err := store.Ping(ctx); err != nil {
		t.Fatalf("Ping failed: %v", err)
	}
}

func TestMemoryStore_DataIsolation(t *testing.T) {
	store := NewMemoryStore()
	defer store.Close()
	ctx := context.Background()

	original := []byte("original")
	if err := store.SetPending(ctx, "iso-1", original, time.Minute); err != nil {
		t.Fatalf("SetPending failed: %v", err)
	}

	// 元のスライスを変更しても取得データに影響しない
	original[0] = 'X'

	got, err := store.GetPending(ctx, "iso-1")
	if err != nil {
		t.Fatalf("GetPending failed: %v", err)
	}
	if got[0] == 'X' {
		t.Fatal("store should copy data on Set, not hold reference")
	}

	// 取得したスライスを変更してもストア内データに影響しない
	got[0] = 'Y'
	got2, err := store.GetPending(ctx, "iso-1")
	if err != nil {
		t.Fatalf("GetPending failed: %v", err)
	}
	if got2[0] == 'Y' {
		t.Fatal("store should copy data on Get, not return reference")
	}
}

// コンパイル時インターフェース適合チェック
// (RedisStore 側の適合チェックは redis_test.go — OSS-SPLIT S1 で pro タグ側のため)
var _ StateStore = (*MemoryStore)(nil)
