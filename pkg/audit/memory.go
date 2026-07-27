package audit

import (
	"sync"
)

// MemoryLogger はインメモリの監査ログ実装。
// PoCフェーズ用。将来的にSQLite等に置き換え可能。
type MemoryLogger struct {
	mu      sync.RWMutex
	entries []Entry
	maxSize int // 最大エントリ数
}

// NewMemoryLogger は指定した最大エントリ数でMemoryLoggerを生成する。
// maxSize が 0 以下の場合はデフォルトの10000を使用する。
func NewMemoryLogger(maxSize int) *MemoryLogger {
	if maxSize <= 0 {
		maxSize = 10000
	}
	return &MemoryLogger{
		entries: make([]Entry, 0, 256),
		maxSize: maxSize,
	}
}

// Log は監査ログエントリを記録する。
// maxSizeを超えた場合は古いエントリから削除する。
func (m *MemoryLogger) Log(entry Entry) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.entries = append(m.entries, entry)

	// maxSizeを超えた場合は古いエントリを切り捨てる
	if len(m.entries) > m.maxSize {
		excess := len(m.entries) - m.maxSize
		// スライスの先頭からexcess個を削除
		copy(m.entries, m.entries[excess:])
		m.entries = m.entries[:m.maxSize]
	}

	return nil
}

// Query はフィルタ条件に合致するエントリを返す。
// 結果は新しい順（タイムスタンプ降順）で返される。
func (m *MemoryLogger) Query(filter Filter) ([]Entry, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	limit := filter.Limit
	if limit <= 0 {
		limit = 100
	}

	// SEC 監査 R2 (FINDING-2): 事前確保 cap は実エントリ数を超える必要がない。
	// 呼び出し側が上限をかけ忘れても、巨大な limit で OOM しないようクランプする
	// (多層防御 — community ビルドや他呼び出し元からの直接呼び出しにも効く)。
	capHint := limit
	if capHint > len(m.entries) {
		capHint = len(m.entries)
	}
	result := make([]Entry, 0, capHint)

	// 新しい順に走査する
	for i := len(m.entries) - 1; i >= 0; i-- {
		e := m.entries[i]

		if filter.Since != nil && e.Timestamp.Before(*filter.Since) {
			continue
		}
		if filter.Until != nil && e.Timestamp.After(*filter.Until) {
			continue
		}
		if filter.DBUser != "" && e.DBUser != filter.DBUser {
			continue
		}
		if filter.EventType != "" && e.EventType != filter.EventType {
			continue
		}
		if filter.Database != "" && e.Database != filter.Database {
			continue
		}

		result = append(result, e)
		if len(result) >= limit {
			break
		}
	}

	return result, nil
}

// Close はリソースを解放する（メモリ実装では何もしない）。
func (m *MemoryLogger) Close() error {
	return nil
}
