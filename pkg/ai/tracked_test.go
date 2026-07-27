package ai

import (
	"errors"
	"testing"

	"github.com/hundkraft/querycop/pkg/billing"
)

func TestTrackedAnalyzerRecordsUsage(t *testing.T) {
	mock := &MockAnalyzer{
		ReportFunc: func(query string) (RiskReport, error) {
			return RiskReport{Score: 30, Reason: "moderate risk"}, nil
		},
	}

	tracker := billing.NewTracker(100)
	ta := NewTrackedAnalyzer(mock, tracker, "openai", "gpt-4o-mini", "tenant-a")

	report, err := ta.AnalyzeSQL("SELECT * FROM users")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if report.Score != 30 {
		t.Errorf("Score = %d, want 30", report.Score)
	}

	if tracker.TotalCalls() != 1 {
		t.Errorf("TotalCalls = %d, want 1", tracker.TotalCalls())
	}

	records := tracker.RecentRecords(1)
	if len(records) != 1 {
		t.Fatalf("expected 1 record, got %d", len(records))
	}
	r := records[0]
	if r.Provider != "openai" {
		t.Errorf("Provider = %q, want %q", r.Provider, "openai")
	}
	if r.Model != "gpt-4o-mini" {
		t.Errorf("Model = %q, want %q", r.Model, "gpt-4o-mini")
	}
	if r.Tenant != "tenant-a" {
		t.Errorf("Tenant = %q, want %q", r.Tenant, "tenant-a")
	}
	if r.QueryHash == "" {
		t.Error("QueryHash should not be empty")
	}
	if r.InputTokens <= 0 {
		t.Errorf("InputTokens = %d, should be > 0", r.InputTokens)
	}
}

func TestTrackedAnalyzerRecordsOnError(t *testing.T) {
	mock := &MockAnalyzer{
		ReportFunc: func(query string) (RiskReport, error) {
			return RiskReport{}, errors.New("API failure")
		},
	}

	tracker := billing.NewTracker(100)
	ta := NewTrackedAnalyzer(mock, tracker, "anthropic", "claude-3", "tenant-b")

	_, err := ta.AnalyzeSQL("DROP TABLE users")
	if err == nil {
		t.Fatal("expected error, got nil")
	}

	// エラー時でも記録されること
	if tracker.TotalCalls() != 1 {
		t.Errorf("TotalCalls = %d, want 1 (should record even on error)", tracker.TotalCalls())
	}

	records := tracker.RecentRecords(1)
	if records[0].Provider != "anthropic" {
		t.Errorf("Provider = %q, want %q", records[0].Provider, "anthropic")
	}
}

func TestTrackedAnalyzerMultipleCalls(t *testing.T) {
	mock := &MockAnalyzer{}
	tracker := billing.NewTracker(100)
	ta := NewTrackedAnalyzer(mock, tracker, "openai", "gpt-4o-mini", "")

	for i := 0; i < 5; i++ {
		_, _ = ta.AnalyzeSQL("SELECT 1")
	}

	if tracker.TotalCalls() != 5 {
		t.Errorf("TotalCalls = %d, want 5", tracker.TotalCalls())
	}
}

func TestTrackedAnalyzerImplementsInterface(t *testing.T) {
	var _ Analyzer = &TrackedAnalyzer{}
}
