package audit

import (
	"testing"
	"time"
)

func TestMemoryLogger_LogAndQuery(t *testing.T) {
	logger := NewMemoryLogger(100)

	entry := Entry{
		ID:        "test-1",
		Timestamp: time.Now(),
		EventType: EventPassthrough,
		DBUser:    "alice",
		Database:  "testdb",
		Query:     "SELECT * FROM users",
		Decision:  "allow",
	}

	if err := logger.Log(entry); err != nil {
		t.Fatalf("Log failed: %v", err)
	}

	entries, err := logger.Query(Filter{})
	if err != nil {
		t.Fatalf("Query failed: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("expected 1 entry, got %d", len(entries))
	}
	if entries[0].ID != "test-1" {
		t.Errorf("expected ID=test-1, got %s", entries[0].ID)
	}
}

func TestMemoryLogger_MaxSizeEviction(t *testing.T) {
	logger := NewMemoryLogger(5)

	// 7件追加 -> 古い2件が削除されて5件残る
	for i := 0; i < 7; i++ {
		entry := Entry{
			ID:        "id-" + string(rune('A'+i)),
			Timestamp: time.Now().Add(time.Duration(i) * time.Second),
			EventType: EventPassthrough,
			DBUser:    "user",
			Query:     "SELECT 1",
		}
		if err := logger.Log(entry); err != nil {
			t.Fatalf("Log failed: %v", err)
		}
	}

	entries, err := logger.Query(Filter{Limit: 100})
	if err != nil {
		t.Fatalf("Query failed: %v", err)
	}
	if len(entries) != 5 {
		t.Fatalf("expected 5 entries after eviction, got %d", len(entries))
	}

	// 最も古いエントリ(id-A, id-B)は削除されているはず
	// 最新順で返されるので最初はid-G
	if entries[0].ID != "id-G" {
		t.Errorf("expected newest entry id-G, got %s", entries[0].ID)
	}
	if entries[4].ID != "id-C" {
		t.Errorf("expected oldest remaining entry id-C, got %s", entries[4].ID)
	}
}

func TestMemoryLogger_FilterSince(t *testing.T) {
	logger := NewMemoryLogger(100)
	base := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)

	for i := 0; i < 5; i++ {
		logger.Log(Entry{
			ID:        "id-" + string(rune('A'+i)),
			Timestamp: base.Add(time.Duration(i) * time.Hour),
			EventType: EventPassthrough,
			DBUser:    "user",
		})
	}

	since := base.Add(3 * time.Hour)
	entries, err := logger.Query(Filter{Since: &since})
	if err != nil {
		t.Fatalf("Query failed: %v", err)
	}
	// id-D (3h), id-E (4h) の2件
	if len(entries) != 2 {
		t.Fatalf("expected 2 entries since 3h, got %d", len(entries))
	}
}

func TestMemoryLogger_FilterUntil(t *testing.T) {
	logger := NewMemoryLogger(100)
	base := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)

	for i := 0; i < 5; i++ {
		logger.Log(Entry{
			ID:        "id-" + string(rune('A'+i)),
			Timestamp: base.Add(time.Duration(i) * time.Hour),
			EventType: EventPassthrough,
			DBUser:    "user",
		})
	}

	until := base.Add(2 * time.Hour)
	entries, err := logger.Query(Filter{Until: &until})
	if err != nil {
		t.Fatalf("Query failed: %v", err)
	}
	// id-A (0h), id-B (1h), id-C (2h) の3件
	if len(entries) != 3 {
		t.Fatalf("expected 3 entries until 2h, got %d", len(entries))
	}
}

func TestMemoryLogger_FilterDBUser(t *testing.T) {
	logger := NewMemoryLogger(100)
	now := time.Now()

	logger.Log(Entry{ID: "1", Timestamp: now, DBUser: "alice", EventType: EventPassthrough})
	logger.Log(Entry{ID: "2", Timestamp: now, DBUser: "bob", EventType: EventBlocked})
	logger.Log(Entry{ID: "3", Timestamp: now, DBUser: "alice", EventType: EventApproved})

	entries, err := logger.Query(Filter{DBUser: "alice"})
	if err != nil {
		t.Fatalf("Query failed: %v", err)
	}
	if len(entries) != 2 {
		t.Fatalf("expected 2 entries for alice, got %d", len(entries))
	}
}

func TestMemoryLogger_FilterEventType(t *testing.T) {
	logger := NewMemoryLogger(100)
	now := time.Now()

	logger.Log(Entry{ID: "1", Timestamp: now, EventType: EventPassthrough})
	logger.Log(Entry{ID: "2", Timestamp: now, EventType: EventBlocked})
	logger.Log(Entry{ID: "3", Timestamp: now, EventType: EventApproved})
	logger.Log(Entry{ID: "4", Timestamp: now, EventType: EventBlocked})

	entries, err := logger.Query(Filter{EventType: EventBlocked})
	if err != nil {
		t.Fatalf("Query failed: %v", err)
	}
	if len(entries) != 2 {
		t.Fatalf("expected 2 blocked entries, got %d", len(entries))
	}
}

func TestMemoryLogger_FilterLimit(t *testing.T) {
	logger := NewMemoryLogger(100)
	now := time.Now()

	for i := 0; i < 10; i++ {
		logger.Log(Entry{
			ID:        "id-" + string(rune('A'+i)),
			Timestamp: now.Add(time.Duration(i) * time.Second),
			EventType: EventPassthrough,
		})
	}

	entries, err := logger.Query(Filter{Limit: 3})
	if err != nil {
		t.Fatalf("Query failed: %v", err)
	}
	if len(entries) != 3 {
		t.Fatalf("expected 3 entries with limit=3, got %d", len(entries))
	}
}

func TestMemoryLogger_DefaultLimit(t *testing.T) {
	logger := NewMemoryLogger(200)
	now := time.Now()

	for i := 0; i < 150; i++ {
		logger.Log(Entry{
			ID:        "id",
			Timestamp: now,
			EventType: EventPassthrough,
		})
	}

	// デフォルトLimit=100
	entries, err := logger.Query(Filter{})
	if err != nil {
		t.Fatalf("Query failed: %v", err)
	}
	if len(entries) != 100 {
		t.Fatalf("expected default limit 100, got %d", len(entries))
	}
}

func TestMemoryLogger_Close(t *testing.T) {
	logger := NewMemoryLogger(10)
	if err := logger.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
}

func TestTruncateQuery(t *testing.T) {
	short := "SELECT 1"
	if got := TruncateQuery(short, 500); got != short {
		t.Errorf("expected %q, got %q", short, got)
	}

	long := ""
	for i := 0; i < 600; i++ {
		long += "x"
	}
	got := TruncateQuery(long, 500)
	if len(got) != 500 {
		t.Errorf("expected length 500, got %d", len(got))
	}
}
