package audit

import (
	"errors"
	"sync"
	"testing"
	"time"
)

// mockLogger はテスト用のLoggerモック。
type mockLogger struct {
	mu      sync.Mutex
	entries []Entry
	closed  bool
	logErr  error
}

func (m *mockLogger) Log(entry Entry) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.logErr != nil {
		return m.logErr
	}
	m.entries = append(m.entries, entry)
	return nil
}

func (m *mockLogger) Query(filter Filter) ([]Entry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.entries, nil
}

func (m *mockLogger) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closed = true
	return nil
}

func TestMultiLogger_Log(t *testing.T) {
	l1 := &mockLogger{}
	l2 := &mockLogger{}
	ml := NewMultiLogger(l1, l2)

	entry := Entry{
		ID:        "test-1",
		Timestamp: time.Now(),
		EventType: EventApproved,
		Query:     "SELECT 1",
	}

	if err := ml.Log(entry); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(l1.entries) != 1 {
		t.Errorf("expected 1 entry in l1, got %d", len(l1.entries))
	}
	if len(l2.entries) != 1 {
		t.Errorf("expected 1 entry in l2, got %d", len(l2.entries))
	}
}

func TestMultiLogger_LogError(t *testing.T) {
	l1 := &mockLogger{logErr: errors.New("write error")}
	l2 := &mockLogger{}
	ml := NewMultiLogger(l1, l2)

	entry := Entry{ID: "test-2", Timestamp: time.Now()}
	err := ml.Log(entry)
	if err == nil {
		t.Fatal("expected error, got nil")
	}

	// l2 should still have received the entry
	if len(l2.entries) != 1 {
		t.Errorf("expected 1 entry in l2 despite l1 error, got %d", len(l2.entries))
	}
}

func TestMultiLogger_Query(t *testing.T) {
	l1 := &mockLogger{entries: []Entry{{ID: "from-l1"}}}
	l2 := &mockLogger{entries: []Entry{{ID: "from-l2"}}}
	ml := NewMultiLogger(l1, l2)

	entries, err := ml.Query(Filter{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(entries) != 1 || entries[0].ID != "from-l1" {
		t.Errorf("expected query to delegate to first logger, got %v", entries)
	}
}

func TestMultiLogger_Close(t *testing.T) {
	l1 := &mockLogger{}
	l2 := &mockLogger{}
	ml := NewMultiLogger(l1, l2)

	if err := ml.Close(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if !l1.closed {
		t.Error("expected l1 to be closed")
	}
	if !l2.closed {
		t.Error("expected l2 to be closed")
	}
}
