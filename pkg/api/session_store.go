package api

import (
	"errors"
	"log/slog"
	"sync"
	"time"
)

// DefaultSessionMax は sessionStore の既定上限。
// S-09: 攻撃者が login を連打しても map が無限に伸びない (DoS 耐性)。
const DefaultSessionMax = 10000

// ErrSessionStoreFull は max に到達しており、expired を reap しても空きが作れなかった場合に返る。
var ErrSessionStoreFull = errors.New("session store: capacity exhausted")

// sessionStore は admin API 用の TTL + max-size 付き in-memory セッションストア。
//
// Admin API では API key ログインや OIDC callback で生まれるセッション token と、
// OIDC state (短命 CSRF トークン) を同じ map に保存していたため、
// 明示的に delete されなかったセッション (例: 8h 経過した admin session) が
// 永続的にメモリに残り、長時間稼働で memory leak となっていた (R-07)。
// さらに max を持たないと login 連打で map が肥大化する DoS 耐性が弱かった (S-09)。
//
// sessionStore は内部 map を保持し、reap() 関数が定期的に expired entry を削除する。
//   - Expiry (Unix second) ベースのまま API を維持。
//   - Start() でバックグラウンド reaper を起動。Stop() で停止。
//   - Stop() 後は Set/Get/Delete を呼んでも map は残存するが、panic はしない
//     (graceful shutdown 時の defer 順序差を想定)。
//   - Set() は max に達していたら先に expired を reap し、それでも満杯なら
//     ErrSessionStoreFull を返す (fail-closed)。
type sessionStore struct {
	mu sync.RWMutex
	// entries: session token or "oidc_state_<state>" → sessionInfo
	entries map[string]sessionInfo
	max     int

	// reaper lifecycle
	reapInterval time.Duration
	stopCh       chan struct{}
	stopOnce     sync.Once
	running      bool
}

// newSessionStore は未起動の store を返す。Start() で reaper を動かす。
// reapInterval=0 ならデフォルト 1 分。max<=0 なら DefaultSessionMax。
func newSessionStore(reapInterval time.Duration, max int) *sessionStore {
	if reapInterval <= 0 {
		reapInterval = time.Minute
	}
	if max <= 0 {
		max = DefaultSessionMax
	}
	return &sessionStore{
		entries:      make(map[string]sessionInfo),
		max:          max,
		reapInterval: reapInterval,
		stopCh:       make(chan struct{}),
	}
}

// Start は reaper goroutine を起動する。複数回呼んでも 2 回目以降は no-op。
func (s *sessionStore) Start() {
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return
	}
	s.running = true
	s.mu.Unlock()

	go s.reapLoop()
}

// Stop は reaper を停止する。Stop 後は Set/Get は引き続き動作する
// (Start/Stop lifecycle と外部からの読み書きは独立)。
// 冪等: 複数回呼んでも safe。
func (s *sessionStore) Stop() {
	s.stopOnce.Do(func() {
		close(s.stopCh)
	})
}

func (s *sessionStore) reapLoop() {
	ticker := time.NewTicker(s.reapInterval)
	defer ticker.Stop()
	for {
		select {
		case <-s.stopCh:
			return
		case <-ticker.C:
			s.reapExpired(time.Now().Unix())
		}
	}
}

// reapExpired は expiry < now の entry を削除する。
// テスト用に now を引数で受ける。
func (s *sessionStore) reapExpired(now int64) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.reapExpiredLocked(now)
}

// reapExpiredLocked は呼び出し側で mu を Lock 済みであること。
func (s *sessionStore) reapExpiredLocked(now int64) int {
	removed := 0
	for k, info := range s.entries {
		if info.Expiry > 0 && now > info.Expiry {
			delete(s.entries, k)
			removed++
		}
	}
	if removed > 0 {
		slog.Debug("session store reaped expired entries",
			slog.Int("count", removed),
			slog.Int("remaining", len(s.entries)))
	}
	return removed
}

// Set は entry を追加 / 上書きする。
// 上限に到達していれば、まず expired を reap して空きを作る。
// それでも満杯なら ErrSessionStoreFull を返す (attacker fail-closed)。
// 既存 key の上書きは上限判定をスキップする。
func (s *sessionStore) Set(key string, info sessionInfo) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, exists := s.entries[key]; exists {
		// 既存 key は上限判定をスキップして更新だけ行う
		s.entries[key] = info
		return nil
	}

	if len(s.entries) >= s.max {
		// 先に expired を刈る
		s.reapExpiredLocked(time.Now().Unix())
		if len(s.entries) >= s.max {
			return ErrSessionStoreFull
		}
	}

	s.entries[key] = info
	return nil
}

// Get は entry を取得する。expiry が過ぎていたら delete してから (false, _) を返す。
// 返す role は呼び出し側で直接参照できる。
func (s *sessionStore) Get(key string) (sessionInfo, bool) {
	s.mu.RLock()
	info, ok := s.entries[key]
	s.mu.RUnlock()
	if !ok {
		return sessionInfo{}, false
	}
	if info.Expiry > 0 && time.Now().Unix() > info.Expiry {
		s.mu.Lock()
		// double-check under write lock (race 防止)
		cur, stillExists := s.entries[key]
		if stillExists && cur.Expiry == info.Expiry {
			delete(s.entries, key)
		}
		s.mu.Unlock()
		return sessionInfo{}, false
	}
	return info, true
}

// Delete は entry を削除する。
func (s *sessionStore) Delete(key string) {
	s.mu.Lock()
	delete(s.entries, key)
	s.mu.Unlock()
}

// Pop は entry を取得しつつ同時に削除する (OIDC state の one-shot 用途)。
func (s *sessionStore) Pop(key string) (sessionInfo, bool) {
	s.mu.Lock()
	info, ok := s.entries[key]
	if ok {
		delete(s.entries, key)
	}
	s.mu.Unlock()
	if !ok {
		return sessionInfo{}, false
	}
	// Pop では expiry チェックは呼び出し側の責任。
	return info, true
}

// Len は現在のエントリ数を返す (テスト / observability 用)。
func (s *sessionStore) Len() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.entries)
}
