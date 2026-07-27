package ai

import (
	"fmt"
	"testing"
)

func TestMockAnalyzer_DefaultReturnsafe(t *testing.T) {
	m := &MockAnalyzer{}
	report, err := m.AnalyzeSQL("DELETE FROM users")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if report.Score != 0 {
		t.Errorf("expected score 0, got %d", report.Score)
	}
	if report.Reason != "mock: safe" {
		t.Errorf("expected reason %q, got %q", "mock: safe", report.Reason)
	}
	if !report.ShouldAutoApprove(DefaultAutoApproveThreshold) {
		t.Error("expected ShouldAutoApprove=true for score 0")
	}
}

func TestMockAnalyzer_CustomReportFunc(t *testing.T) {
	m := &MockAnalyzer{
		ReportFunc: func(query string) (RiskReport, error) {
			return RiskReport{Score: 85, Reason: "WHERE clause missing"}, nil
		},
	}
	report, err := m.AnalyzeSQL("DELETE FROM users")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if report.Score != 85 {
		t.Errorf("expected score 85, got %d", report.Score)
	}
	if report.Reason != "WHERE clause missing" {
		t.Errorf("expected reason %q, got %q", "WHERE clause missing", report.Reason)
	}
	if report.ShouldAutoApprove(DefaultAutoApproveThreshold) {
		t.Error("expected ShouldAutoApprove=false for score 85")
	}
}

func TestMockAnalyzer_ErrorReturn(t *testing.T) {
	m := &MockAnalyzer{
		ReportFunc: func(query string) (RiskReport, error) {
			return RiskReport{}, fmt.Errorf("API connection failed")
		},
	}
	_, err := m.AnalyzeSQL("UPDATE users SET name='test'")
	if err == nil {
		t.Fatal("expected error but got nil")
	}
	if err.Error() != "API connection failed" {
		t.Errorf("expected error %q, got %q", "API connection failed", err.Error())
	}
}

func TestMockAnalyzer_ImplementsAnalyzerInterface(t *testing.T) {
	// コンパイル時にインターフェース準拠を確認
	var _ Analyzer = (*MockAnalyzer)(nil)
}

func TestRiskReport_SQLInjectionFields(t *testing.T) {
	report := RiskReport{
		Score:          95,
		Reason:         "SQL Injection detected: UNION SELECT",
		IsSQLInjection: true,
		InjectionType:  "union",
	}
	if !report.IsSQLInjection {
		t.Error("expected is_sql_injection=true")
	}
	if report.InjectionType != "union" {
		t.Error("expected injection_type=union")
	}
	if report.ShouldAutoApprove(DefaultAutoApproveThreshold) {
		t.Error("score 95 should not auto-approve")
	}
}

func TestRiskReport_NoInjection(t *testing.T) {
	report := RiskReport{Score: 10, Reason: "safe query"}
	if report.IsSQLInjection {
		t.Error("expected is_sql_injection=false")
	}
	if report.InjectionType != "" {
		t.Error("expected empty injection_type")
	}
}

func TestMockAnalyzer_QueryPassedToReportFunc(t *testing.T) {
	var receivedQuery string
	m := &MockAnalyzer{
		ReportFunc: func(query string) (RiskReport, error) {
			receivedQuery = query
			return RiskReport{Score: 50, Reason: "test"}, nil
		},
	}
	inputQuery := "UPDATE users SET email='x' WHERE id=1"
	m.AnalyzeSQL(inputQuery)
	if receivedQuery != inputQuery {
		t.Errorf("expected query %q to be passed to ReportFunc, got %q", inputQuery, receivedQuery)
	}
}
