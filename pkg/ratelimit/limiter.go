package ratelimit

import (
	"sync"
	"time"
)

// Config はレートリミットの設定。
type Config struct {
	RequestsPerSecond float64       // 1秒あたりの許可リクエスト数
	BurstSize         int           // バースト許容数
	BlockDuration     time.Duration // 制限超過時のブロック期間
}

// Limiter はIPアドレスまたはユーザー単位のレートリミッタ。
type Limiter struct {
	mu      sync.Mutex
	config  Config
	buckets map[string]*bucket
	nowFunc func() time.Time // テスト用の時刻関数
	stopCh  chan struct{}
}

type bucket struct {
	tokens    float64
	lastCheck time.Time
	blocked   bool
	blockedAt time.Time
}

// New は新しい Limiter を生成する。
func New(config Config) *Limiter {
	l := &Limiter{
		config:  config,
		buckets: make(map[string]*bucket),
		nowFunc: time.Now,
		stopCh:  make(chan struct{}),
	}
	go l.cleanupLoop()
	return l
}

// Stop はcleanupLoopのgoroutineを停止する。
func (l *Limiter) Stop() {
	select {
	case <-l.stopCh:
		// already closed
	default:
		close(l.stopCh)
	}
}

// Allow はキーに対するリクエストを許可するか判定する。
// 許可される場合はtrue、ブロックされる場合はfalseを返す。
func (l *Limiter) Allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.nowFunc()
	b, ok := l.buckets[key]
	if !ok {
		b = &bucket{
			tokens:    float64(l.config.BurstSize),
			lastCheck: now,
		}
		l.buckets[key] = b
	}

	// ブロック中の場合
	if b.blocked {
		if now.Sub(b.blockedAt) < l.config.BlockDuration {
			return false
		}
		// ブロック解除
		b.blocked = false
		b.tokens = float64(l.config.BurstSize)
		b.lastCheck = now
	}

	// トークンを補充
	elapsed := now.Sub(b.lastCheck).Seconds()
	b.tokens += elapsed * l.config.RequestsPerSecond
	if b.tokens > float64(l.config.BurstSize) {
		b.tokens = float64(l.config.BurstSize)
	}
	b.lastCheck = now

	// トークン消費
	if b.tokens >= 1 {
		b.tokens--
		return true
	}

	// トークン不足: ブロック
	b.blocked = true
	b.blockedAt = now
	return false
}

// IsBlocked はキーが現在ブロック中かを返す。
func (l *Limiter) IsBlocked(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	b, ok := l.buckets[key]
	if !ok {
		return false
	}
	now := l.nowFunc()
	if b.blocked && now.Sub(b.blockedAt) >= l.config.BlockDuration {
		b.blocked = false
		return false
	}
	return b.blocked
}

// ActiveKeys はアクティブなキー数を返す。
func (l *Limiter) ActiveKeys() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.buckets)
}

// cleanupLoop は古いバケットを定期的に削除する。
func (l *Limiter) cleanupLoop() {
	ticker := time.NewTicker(60 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			l.cleanup()
		case <-l.stopCh:
			return
		}
	}
}

func (l *Limiter) cleanup() {
	l.mu.Lock()
	now := l.nowFunc()
	for key, b := range l.buckets {
		if now.Sub(b.lastCheck) > 5*time.Minute {
			delete(l.buckets, key)
		}
	}
	l.mu.Unlock()
}
