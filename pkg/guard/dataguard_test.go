package guard

import (
	"sync"
	"testing"
	"time"
)

func TestTrackResponse_WithinLimit(t *testing.T) {
	tracker := NewSessionTracker(Config{
		MaxResponseBytes:  1024,
		MaxBytesPerWindow: 0, // ウィンドウ制限なし
	})

	// 制限内のデータは通過する
	if err := tracker.TrackResponse(512); err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	if err := tracker.TrackResponse(512); err != nil {
		t.Fatalf("expected no error at exactly limit, got: %v", err)
	}

	cur, _, _ := tracker.Stats()
	if cur != 1024 {
		t.Fatalf("expected currentBytes=1024, got %d", cur)
	}
}

func TestTrackResponse_ExceedsLimit(t *testing.T) {
	tracker := NewSessionTracker(Config{
		MaxResponseBytes:  1024,
		MaxBytesPerWindow: 0,
	})

	if err := tracker.TrackResponse(512); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// 制限超過
	err := tracker.TrackResponse(513)
	if err == nil {
		t.Fatal("expected error for exceeding limit, got nil")
	}

	_, _, violated := tracker.Stats()
	if !violated {
		t.Fatal("expected violated=true")
	}

	// 一度違反したら以降もエラー
	err = tracker.TrackResponse(1)
	if err == nil {
		t.Fatal("expected error after violation, got nil")
	}
}

func TestTrackResponse_WindowLimit(t *testing.T) {
	tracker := NewSessionTracker(Config{
		MaxResponseBytes:  0, // 単一クエリ制限なし
		MaxBytesPerWindow: 2048,
		WindowDuration:    1 * time.Second,
	})

	// ウィンドウ内で累積
	if err := tracker.TrackResponse(1024); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	tracker.ResetQuery() // 新クエリ

	if err := tracker.TrackResponse(1024); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// ウィンドウ制限超過
	tracker.ResetQuery()
	err := tracker.TrackResponse(1)
	if err == nil {
		t.Fatal("expected window limit error, got nil")
	}
}

func TestTrackResponse_WindowReset(t *testing.T) {
	config := Config{
		MaxResponseBytes:  0,
		MaxBytesPerWindow: 1024,
		WindowDuration:    50 * time.Millisecond,
	}
	tracker := NewSessionTracker(config)

	if err := tracker.TrackResponse(1000); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// ウィンドウが期限切れになるのを待つ
	time.Sleep(60 * time.Millisecond)

	// ウィンドウリセット後はカウンタがリセットされる
	if err := tracker.TrackResponse(500); err != nil {
		t.Fatalf("expected success after window reset, got: %v", err)
	}

	_, windowBytes, _ := tracker.Stats()
	if windowBytes != 500 {
		t.Fatalf("expected windowBytes=500 after reset, got %d", windowBytes)
	}
}

func TestResetQuery(t *testing.T) {
	tracker := NewSessionTracker(Config{
		MaxResponseBytes:  1024,
		MaxBytesPerWindow: 0,
	})

	if err := tracker.TrackResponse(800); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	tracker.ResetQuery()

	cur, _, _ := tracker.Stats()
	if cur != 0 {
		t.Fatalf("expected currentBytes=0 after reset, got %d", cur)
	}

	// リセット後は再び制限内で使える
	if err := tracker.TrackResponse(800); err != nil {
		t.Fatalf("expected success after reset, got: %v", err)
	}
}

func TestConcurrentSafety(t *testing.T) {
	tracker := NewSessionTracker(Config{
		MaxResponseBytes:  0,
		MaxBytesPerWindow: 0,
	})

	var wg sync.WaitGroup
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = tracker.TrackResponse(100)
		}()
	}
	wg.Wait()

	cur, window, _ := tracker.Stats()
	// 並行実行のため厳密な値は保証できないが、
	// ミューテックスによりデータ破壊がないことを確認
	if cur <= 0 {
		t.Fatalf("expected currentBytes > 0, got %d", cur)
	}
	if window <= 0 {
		t.Fatalf("expected windowBytes > 0, got %d", window)
	}
}

func TestDefaultConfig(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.MaxResponseBytes != 100*1024*1024 {
		t.Fatalf("expected MaxResponseBytes=100MB, got %d", cfg.MaxResponseBytes)
	}
	if cfg.MaxBytesPerWindow != 500*1024*1024 {
		t.Fatalf("expected MaxBytesPerWindow=500MB, got %d", cfg.MaxBytesPerWindow)
	}
	if cfg.WindowDuration != 60*time.Second {
		t.Fatalf("expected WindowDuration=60s, got %v", cfg.WindowDuration)
	}
	if cfg.MaxRowEstimate != 100000 {
		t.Fatalf("expected MaxRowEstimate=100000, got %d", cfg.MaxRowEstimate)
	}
}

func TestZeroLimits_NoEnforcement(t *testing.T) {
	tracker := NewSessionTracker(Config{
		MaxResponseBytes:  0,
		MaxBytesPerWindow: 0,
	})

	// 制限なし: 大量データも通過
	if err := tracker.TrackResponse(1 << 30); err != nil {
		t.Fatalf("expected no error with zero limits, got: %v", err)
	}
}
