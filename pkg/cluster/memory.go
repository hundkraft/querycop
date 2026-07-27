package cluster

import (
	"context"
	"fmt"
	"sync"
	"time"
)

// storeEntry はTTL付きデータエントリ。
type storeEntry struct {
	Data      []byte
	ExpiresAt time.Time
}

// isExpired はエントリが期限切れかどうかを返す。
func (e *storeEntry) isExpired() bool {
	return !e.ExpiresAt.IsZero() && time.Now().After(e.ExpiresAt)
}

// MemoryStore はインメモリのStateStore実装。
// 単一プロセス内でのみ有効。テストやシングルノード運用向け。
type MemoryStore struct {
	mu         sync.RWMutex
	pending    map[string]storeEntry
	breakGlass *storeEntry
	locks      map[string]time.Time
	subs       map[string][]chan string // channel name -> subscriber channels
	closed     bool
}

// NewMemoryStore は新しいMemoryStoreを生成する。
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		pending: make(map[string]storeEntry),
		locks:   make(map[string]time.Time),
		subs:    make(map[string][]chan string),
	}
}

func (m *MemoryStore) checkClosed() error {
	if m.closed {
		return fmt.Errorf("store is closed")
	}
	return nil
}

// SetPending は承認待ちリクエストを保存する。
func (m *MemoryStore) SetPending(_ context.Context, id string, data []byte, ttl time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.checkClosed(); err != nil {
		return err
	}

	entry := storeEntry{
		Data: make([]byte, len(data)),
	}
	copy(entry.Data, data)
	if ttl > 0 {
		entry.ExpiresAt = time.Now().Add(ttl)
	}
	m.pending[id] = entry
	return nil
}

// GetPending は指定IDの承認待ちリクエストを取得する。
// 期限切れの場合は自動削除してエラーを返す。
func (m *MemoryStore) GetPending(_ context.Context, id string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.checkClosed(); err != nil {
		return nil, err
	}

	entry, ok := m.pending[id]
	if !ok {
		return nil, fmt.Errorf("pending request not found: %s", id)
	}
	if entry.isExpired() {
		delete(m.pending, id)
		return nil, fmt.Errorf("pending request expired: %s", id)
	}

	result := make([]byte, len(entry.Data))
	copy(result, entry.Data)
	return result, nil
}

// DeletePending は指定IDの承認待ちリクエストを削除する。
func (m *MemoryStore) DeletePending(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.checkClosed(); err != nil {
		return err
	}

	delete(m.pending, id)
	return nil
}

// ListPending は全ての有効な承認待ちリクエストを返す。
// 期限切れエントリは自動的に除外・削除される。
func (m *MemoryStore) ListPending(_ context.Context) (map[string][]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.checkClosed(); err != nil {
		return nil, err
	}

	result := make(map[string][]byte)
	for id, entry := range m.pending {
		if entry.isExpired() {
			delete(m.pending, id)
			continue
		}
		data := make([]byte, len(entry.Data))
		copy(data, entry.Data)
		result[id] = data
	}
	return result, nil
}

// SetBreakGlass はBreak-Glass状態を保存する。
func (m *MemoryStore) SetBreakGlass(_ context.Context, data []byte, ttl time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.checkClosed(); err != nil {
		return err
	}

	entry := &storeEntry{
		Data: make([]byte, len(data)),
	}
	copy(entry.Data, data)
	if ttl > 0 {
		entry.ExpiresAt = time.Now().Add(ttl)
	}
	m.breakGlass = entry
	return nil
}

// GetBreakGlass はBreak-Glass状態を取得する。
// 戻り値: (data, exists, error)
func (m *MemoryStore) GetBreakGlass(_ context.Context) ([]byte, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.checkClosed(); err != nil {
		return nil, false, err
	}

	if m.breakGlass == nil {
		return nil, false, nil
	}
	if m.breakGlass.isExpired() {
		m.breakGlass = nil
		return nil, false, nil
	}

	result := make([]byte, len(m.breakGlass.Data))
	copy(result, m.breakGlass.Data)
	return result, true, nil
}

// DeleteBreakGlass はBreak-Glass状態を削除する。
func (m *MemoryStore) DeleteBreakGlass(_ context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.checkClosed(); err != nil {
		return err
	}

	m.breakGlass = nil
	return nil
}

// AcquireLock は指定キーの分散ロックを取得する。
// 既にロックが保持されていて有効期限内の場合はfalseを返す。
func (m *MemoryStore) AcquireLock(_ context.Context, key string, ttl time.Duration) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.checkClosed(); err != nil {
		return false, err
	}

	if expiresAt, held := m.locks[key]; held {
		if time.Now().Before(expiresAt) {
			return false, nil
		}
		// ロックは期限切れなので再取得可能
	}

	m.locks[key] = time.Now().Add(ttl)
	return true, nil
}

// ReleaseLock は指定キーのロックを解放する。
func (m *MemoryStore) ReleaseLock(_ context.Context, key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.checkClosed(); err != nil {
		return err
	}

	delete(m.locks, key)
	return nil
}

// Publish は in-process subscribers にメッセージを送信する。
func (m *MemoryStore) Publish(_ context.Context, channel string, message string) error {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.closed {
		return fmt.Errorf("store is closed")
	}
	for _, ch := range m.subs[channel] {
		select {
		case ch <- message:
		default: // non-blocking: subscriber が遅い場合は drop
		}
	}
	return nil
}

// Subscribe は in-process channel を返す。cancel で unsubscribe。
func (m *MemoryStore) Subscribe(_ context.Context, channel string) (<-chan string, func(), error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return nil, nil, fmt.Errorf("store is closed")
	}
	ch := make(chan string, 1)
	m.subs[channel] = append(m.subs[channel], ch)
	cancel := func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		subs := m.subs[channel]
		for i, s := range subs {
			if s == ch {
				m.subs[channel] = append(subs[:i], subs[i+1:]...)
				break
			}
		}
		close(ch)
	}
	return ch, cancel, nil
}

// Ping はストアの生存確認を行う。
func (m *MemoryStore) Ping(_ context.Context) error {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.checkClosed()
}

// Close はストアを閉じる。以降の操作はエラーを返す。
func (m *MemoryStore) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closed = true
	m.pending = nil
	m.breakGlass = nil
	m.locks = nil
	return nil
}
