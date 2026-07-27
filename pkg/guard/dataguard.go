package guard

import (
	"fmt"
	"log/slog"
	"sync"
	"time"
)

// Config はデータガードの設定。
type Config struct {
	MaxResponseBytes  int64         // 1クエリ応答の最大バイト数（デフォルト: 100MB）
	MaxRowEstimate    int           // 推定行数の最大値（デフォルト: 100000）
	WindowDuration    time.Duration // 監視ウィンドウ（デフォルト: 60秒）
	MaxBytesPerWindow int64         // ウィンドウあたりの最大バイト数（デフォルト: 500MB）
}

// DefaultConfig はデフォルト設定を返す。
func DefaultConfig() Config {
	return Config{
		MaxResponseBytes:  100 * 1024 * 1024, // 100MB
		MaxRowEstimate:    100000,
		WindowDuration:    60 * time.Second,
		MaxBytesPerWindow: 500 * 1024 * 1024, // 500MB
	}
}

// SessionTracker はセッション単位のデータ転送量を追跡する。
type SessionTracker struct {
	mu              sync.Mutex
	config          Config
	currentBytes    int64 // 現在のクエリ応答の累積バイト数
	windowBytes     int64 // ウィンドウ内の累積バイト数
	windowStart     time.Time
	violated        bool
	violationReason string
}

// NewSessionTracker は新しいSessionTrackerを生成する。
func NewSessionTracker(config Config) *SessionTracker {
	return &SessionTracker{
		config:      config,
		windowStart: time.Now(),
	}
}

// newSessionTrackerWithClock はテスト用にwindowStartを指定して生成する。
func newSessionTrackerWithClock(config Config, now time.Time) *SessionTracker {
	return &SessionTracker{
		config:      config,
		windowStart: now,
	}
}

// TrackResponse はレスポンスデータを追跡し、閾値超過を判定する。
// 超過した場合はerrorを返す。
func (s *SessionTracker) TrackResponse(dataSize int) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	// 一度違反が発生した接続は永続的にブロック（セキュリティ優先設計）。
	// クライアントは接続を再確立する必要がある。
	if s.violated {
		return fmt.Errorf("data guard: %s (reconnect to continue)", s.violationReason)
	}

	s.currentBytes += int64(dataSize)
	s.windowBytes += int64(dataSize)

	// 単一クエリ応答の制限チェック
	if s.config.MaxResponseBytes > 0 && s.currentBytes > s.config.MaxResponseBytes {
		s.violated = true
		s.violationReason = fmt.Sprintf("response size %d bytes exceeds limit %d bytes",
			s.currentBytes, s.config.MaxResponseBytes)
		slog.Error("data guard violation", slog.String("reason", s.violationReason))
		return fmt.Errorf("data guard: %s", s.violationReason)
	}

	// ウィンドウ制限チェック
	now := time.Now()
	if now.Sub(s.windowStart) > s.config.WindowDuration {
		// ウィンドウリセット
		s.windowBytes = int64(dataSize)
		s.windowStart = now
	}
	if s.config.MaxBytesPerWindow > 0 && s.windowBytes > s.config.MaxBytesPerWindow {
		s.violated = true
		s.violationReason = fmt.Sprintf("window transfer %d bytes exceeds limit %d bytes in %v",
			s.windowBytes, s.config.MaxBytesPerWindow, s.config.WindowDuration)
		slog.Error("data guard violation", slog.String("reason", s.violationReason))
		return fmt.Errorf("data guard: %s", s.violationReason)
	}

	return nil
}

// ResetQuery は新しいクエリの開始時に単一クエリカウンタをリセットする。
func (s *SessionTracker) ResetQuery() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.currentBytes = 0
}

// Stats は現在のトラッカー統計を返す。
func (s *SessionTracker) Stats() (currentBytes, windowBytes int64, violated bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.currentBytes, s.windowBytes, s.violated
}
