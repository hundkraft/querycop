package main

import "testing"

// TestShouldFail_FailSafe は CLI ゲートの fail-open 回帰テスト。
//
// 旧実装は levels[overallRisk] >= levels[failOn] という素朴な map lookup で、
// 未知 / 空の overallRisk は levels[x]==0 となり、どんな failOn でも
// 「0 >= N」が false になって fail をすり抜けていた（fail-open）。
// AI 解析が全滅した時の OverallRisk="unknown" を gate が見逃さないよう、
// 未知＝危険方向（fail=true）へ倒すことを検証する。
func TestShouldFail_FailSafe(t *testing.T) {
	tests := []struct {
		name        string
		overallRisk string
		failOn      string
		want        bool
	}{
		// 既知ラベルの通常判定
		{"low_vs_critical", "low", "critical", false},
		{"critical_vs_critical", "critical", "critical", true},
		{"high_vs_high", "high", "high", true},
		{"medium_vs_high", "medium", "high", false},
		{"high_vs_medium", "high", "medium", true},
		{"low_vs_low", "low", "low", true},

		// fail-safe: 未知 / 空の overallRisk は必ず fail
		{"unknown_risk_fails", "unknown", "critical", true},
		{"empty_risk_fails", "", "critical", true},
		{"garbage_risk_fails", "banana", "high", true},
		{"unknown_risk_low_threshold", "unknown", "low", true},

		// fail-safe: 未知の failOn は critical(=4) 扱い（gate が緩まない）
		{"high_vs_unknown_failon", "high", "bogus", false},
		{"critical_vs_unknown_failon", "critical", "bogus", true},
		{"empty_failon_treated_critical", "high", "", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := shouldFail(tt.overallRisk, tt.failOn)
			if got != tt.want {
				t.Errorf("shouldFail(%q, %q) = %v, want %v", tt.overallRisk, tt.failOn, got, tt.want)
			}
		})
	}
}
