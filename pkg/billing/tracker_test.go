package billing

import (
	"sync"
	"testing"
	"time"
)

func TestTrackerRecord(t *testing.T) {
	tr := NewTracker(100)

	tr.Record(UsageRecord{
		Provider:     "openai",
		Model:        "gpt-4o-mini",
		InputTokens:  500,
		OutputTokens: 100,
		Tenant:       "tenant-a",
	})

	if got := tr.TotalCalls(); got != 1 {
		t.Errorf("TotalCalls() = %d, want 1", got)
	}
	if got := tr.TotalInputTokens(); got != 500 {
		t.Errorf("TotalInputTokens() = %d, want 500", got)
	}
	if got := tr.TotalOutputTokens(); got != 100 {
		t.Errorf("TotalOutputTokens() = %d, want 100", got)
	}
}

func TestTrackerRecordSetsTotalTokens(t *testing.T) {
	tr := NewTracker(100)
	tr.Record(UsageRecord{InputTokens: 300, OutputTokens: 50})

	records := tr.RecentRecords(1)
	if len(records) != 1 {
		t.Fatalf("expected 1 record, got %d", len(records))
	}
	if records[0].TotalTokens != 350 {
		t.Errorf("TotalTokens = %d, want 350", records[0].TotalTokens)
	}
}

func TestTrackerRecordSetsTimestamp(t *testing.T) {
	tr := NewTracker(100)
	before := time.Now()
	tr.Record(UsageRecord{InputTokens: 10, OutputTokens: 5})
	after := time.Now()

	records := tr.RecentRecords(1)
	if records[0].Timestamp.Before(before) || records[0].Timestamp.After(after) {
		t.Errorf("timestamp %v not in range [%v, %v]", records[0].Timestamp, before, after)
	}
}

func TestTrackerSummaryPeriodFilter(t *testing.T) {
	tr := NewTracker(100)
	base := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)

	// 3月の記録
	tr.Record(UsageRecord{
		Timestamp:    base.Add(1 * time.Hour),
		InputTokens:  1000,
		OutputTokens: 200,
	})
	// 4月の記録
	tr.Record(UsageRecord{
		Timestamp:    base.Add(31 * 24 * time.Hour),
		InputTokens:  500,
		OutputTokens: 100,
	})

	// 3月だけ
	march := tr.Summary(base, base.Add(31*24*time.Hour))
	if march.TotalCalls != 1 {
		t.Errorf("march TotalCalls = %d, want 1", march.TotalCalls)
	}
	if march.TotalInputTokens != 1000 {
		t.Errorf("march TotalInputTokens = %d, want 1000", march.TotalInputTokens)
	}
}

func TestTrackerSummaryCostEstimate(t *testing.T) {
	tr := NewTracker(100)
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

	tr.Record(UsageRecord{
		Timestamp:    base,
		InputTokens:  1000000, // 1M
		OutputTokens: 1000000, // 1M
	})

	s := tr.Summary(base, base.Add(24*time.Hour))
	// $0.15/1M input + $0.60/1M output = $0.75
	expectedCost := 0.75
	if diff := s.EstimatedCostUSD - expectedCost; diff > 0.001 || diff < -0.001 {
		t.Errorf("EstimatedCostUSD = %f, want %f", s.EstimatedCostUSD, expectedCost)
	}
}

func TestTrackerRecentRecords(t *testing.T) {
	tr := NewTracker(100)

	for i := 0; i < 5; i++ {
		tr.Record(UsageRecord{InputTokens: i * 100, OutputTokens: 10})
	}

	records := tr.RecentRecords(3)
	if len(records) != 3 {
		t.Fatalf("expected 3 records, got %d", len(records))
	}
	// 直近3件は i=2,3,4
	if records[0].InputTokens != 200 {
		t.Errorf("records[0].InputTokens = %d, want 200", records[0].InputTokens)
	}
	if records[2].InputTokens != 400 {
		t.Errorf("records[2].InputTokens = %d, want 400", records[2].InputTokens)
	}
}

func TestTrackerRecentRecordsMoreThanAvailable(t *testing.T) {
	tr := NewTracker(100)
	tr.Record(UsageRecord{InputTokens: 10, OutputTokens: 5})

	records := tr.RecentRecords(100)
	if len(records) != 1 {
		t.Errorf("expected 1 record, got %d", len(records))
	}
}

func TestTrackerMaxSizeTrimming(t *testing.T) {
	tr := NewTracker(3)

	for i := 0; i < 10; i++ {
		tr.Record(UsageRecord{InputTokens: i * 100, OutputTokens: 10})
	}

	records := tr.RecentRecords(10)
	if len(records) != 3 {
		t.Fatalf("expected 3 records after trimming, got %d", len(records))
	}
	// 直近3件は i=7,8,9
	if records[0].InputTokens != 700 {
		t.Errorf("records[0].InputTokens = %d, want 700", records[0].InputTokens)
	}

	// アトミックカウンタは全10件分
	if got := tr.TotalCalls(); got != 10 {
		t.Errorf("TotalCalls() = %d, want 10", got)
	}
}

func TestTracker_SliceTrimGC(t *testing.T) {
	maxSize := 5
	tr := NewTracker(maxSize)

	// maxSize + 10 件記録してトリミングを発生させる
	for i := 0; i < maxSize+10; i++ {
		tr.Record(UsageRecord{InputTokens: i * 100, OutputTokens: 10})
	}

	records := tr.RecentRecords(maxSize + 10)
	if len(records) != maxSize {
		t.Fatalf("expected %d records, got %d", maxSize, len(records))
	}

	// 内部スライスのcapacityがmaxSizeであることを確認（GCが古い要素を回収可能）
	tr.mu.RLock()
	c := cap(tr.records)
	tr.mu.RUnlock()
	if c != maxSize {
		t.Errorf("expected records cap %d, got %d", maxSize, c)
	}
}

func TestTrackerConcurrentSafety(t *testing.T) {
	tr := NewTracker(1000)
	var wg sync.WaitGroup

	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			tr.Record(UsageRecord{
				Provider:     "openai",
				InputTokens:  100,
				OutputTokens: 50,
			})
		}(i)
	}

	// 並行で読み取りも行う
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = tr.TotalCalls()
			_ = tr.RecentRecords(10)
			_ = tr.Summary(time.Time{}, time.Now().Add(time.Hour))
		}()
	}

	wg.Wait()

	if got := tr.TotalCalls(); got != 100 {
		t.Errorf("TotalCalls() = %d, want 100", got)
	}
}
