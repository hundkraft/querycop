package ai

// MockAnalyzer はテスト用のAnalyzer実装。
// 返すRiskReportを外部から設定可能にする。
type MockAnalyzer struct {
	// ReportFunc が設定されている場合はそれを呼ぶ。
	// nil の場合はデフォルト（score=0, auto_approve=true）を返す。
	ReportFunc func(query string) (RiskReport, error)
}

func (m *MockAnalyzer) AnalyzeSQL(query string) (RiskReport, error) {
	if m.ReportFunc != nil {
		return m.ReportFunc(query)
	}
	return RiskReport{Score: 0, Reason: "mock: safe"}, nil
}
