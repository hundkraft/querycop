package proxy

// H3 回帰テスト: AI 安全弁の隙間。
//
// 監査で確認された HIGH バグ:
//   - override 判定が `riskScore < 10` かつ生 bytes.Contains(DELETE/DROP/TRUNCATE)
//     のみだったため、(1) [10, autoApproveThreshold) の破壊的クエリと
//     (2) UPDATE / ALTER が override をすり抜けて auto-approve されていた。
//
// 修正後は req.action（決定論的分類）が破壊的かつ score < threshold のとき
// score を max(threshold,50) に強制し、必ず人手承認に回す（auto-approve しない）。
//
// 本テストは runAIAnalysis を直接呼び、破壊的クエリ（DELETE/UPDATE/ALTER/DROP/
// TRUNCATE）に AI score 0/10/19 を与えても autoApproved=false になることを assert する。

import (
	"testing"
	"time"

	"github.com/hundkraft/querycop/pkg/ai"
	"github.com/hundkraft/querycop/pkg/auth"
)

func TestRunAIAnalysis_H3_DestructiveNeverAutoApproved(t *testing.T) {
	// 破壊的クエリの代表例。query 文字列は classifyAction が分類する。
	destructiveQueries := []struct {
		name  string
		query string
	}{
		{"delete", "DELETE FROM users"},
		{"delete_where", "DELETE FROM users WHERE id = 1"},
		{"update", "UPDATE users SET admin = true"},
		{"update_where", "UPDATE users SET admin = true WHERE id = 1"},
		{"alter", "ALTER TABLE users ADD COLUMN x INT"},
		{"drop", "DROP TABLE users"},
		{"truncate", "TRUNCATE users"},
	}

	// 旧実装がすり抜けを許した AI スコア群:
	//   0  : <10 だが UPDATE/ALTER は keyword に無くすり抜け
	//   10 : >=10 なので override されず、[10,20) で auto-approve
	//   19 : 同上 (threshold=20 直下)
	lowScores := []int{0, 10, 19}

	for _, dq := range destructiveQueries {
		for _, score := range lowScores {
			t.Run(dq.name+"_score"+itoa(score), func(t *testing.T) {
				analyzer := &ai.MockAnalyzer{
					ReportFunc: func(string) (ai.RiskReport, error) {
						return ai.RiskReport{Score: score, Reason: "mock low score"}, nil
					},
				}
				interceptor := NewApprovalInterceptor(5*time.Second, WithAnalyzer(analyzer))

				data := []byte(dq.query)
				req := &queryRequest{
					data:    data,
					ctx:     ConnectionContext{DBUser: "attacker"},
					sqlBody: data,
					action:  classifyAction(data),
				}

				// 前提: classifyAction が破壊的に分類していること。
				if !req.isDestructive() {
					t.Fatalf("precondition failed: %q classified as %q (not destructive)", dq.query, req.action)
				}

				res := interceptor.runAIAnalysis(req, "test-id", dq.query, dq.query)
				if res.autoApproved {
					t.Fatalf("H3 BYPASS: destructive %q with AI score %d was auto-approved (must require human approval)", dq.query, score)
				}
				// 強制された score は auto-approve しきい値 (20) 以上であること。
				if res.riskScore < ai.DefaultAutoApproveThreshold {
					t.Errorf("forced score %d < threshold %d for %q (score=%d)", res.riskScore, ai.DefaultAutoApproveThreshold, dq.query, score)
				}
			})
		}
	}
}

// TestRunAIAnalysis_H3_NonDestructiveStillAutoApproves は回帰防止。
// 非破壊（SELECT）の低スコアは従来通り auto-approve される（over-block しない）。
func TestRunAIAnalysis_H3_NonDestructiveStillAutoApproves(t *testing.T) {
	analyzer := &ai.MockAnalyzer{
		ReportFunc: func(string) (ai.RiskReport, error) {
			return ai.RiskReport{Score: 5, Reason: "safe select"}, nil
		},
	}
	interceptor := NewApprovalInterceptor(5*time.Second, WithAnalyzer(analyzer))

	data := []byte("SELECT id, name FROM users WHERE id = 1")
	req := &queryRequest{
		data:    data,
		ctx:     ConnectionContext{DBUser: "reader"},
		sqlBody: data,
		action:  classifyAction(data),
	}
	if req.action != auth.ActionSelect {
		t.Fatalf("precondition: SELECT classified as %q", req.action)
	}

	res := interceptor.runAIAnalysis(req, "test-id", string(data), string(data))
	if !res.autoApproved {
		t.Fatalf("non-destructive low-score SELECT should auto-approve; got autoApproved=false (score=%d)", res.riskScore)
	}
}

// TestRunAIAnalysis_H3_DestructiveHighScoreUnchanged は、既に threshold 以上の
// 破壊的クエリでは score を無理に書き換えない（理由文字列の二重付与等を避ける）
// ことを確認する。auto-approve されない点は同じ。
func TestRunAIAnalysis_H3_DestructiveHighScoreUnchanged(t *testing.T) {
	analyzer := &ai.MockAnalyzer{
		ReportFunc: func(string) (ai.RiskReport, error) {
			return ai.RiskReport{Score: 80, Reason: "obviously risky"}, nil
		},
	}
	interceptor := NewApprovalInterceptor(5*time.Second, WithAnalyzer(analyzer))

	data := []byte("DELETE FROM users")
	req := &queryRequest{
		data:    data,
		ctx:     ConnectionContext{DBUser: "attacker"},
		sqlBody: data,
		action:  classifyAction(data),
	}
	res := interceptor.runAIAnalysis(req, "test-id", string(data), string(data))
	if res.autoApproved {
		t.Fatalf("destructive high-score query must not auto-approve")
	}
	if res.riskScore != 80 {
		t.Errorf("score should be left unchanged at 80, got %d", res.riskScore)
	}
}

// itoa は小さな非負整数をテスト名用に変換する軽量ヘルパ。
func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}
