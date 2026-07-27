package proxy

import (
	"strings"
	"testing"

	"github.com/hundkraft/querycop/pkg/ai"
)

// M1-c 回帰テスト: redact-before-truncate。
//
// 旧実装は preview を 200 字に truncate してから AI に渡していた。PII (クレカ等) が
// 200 字境界に跨ると、AI 側の桁チェック (13桁以上) を外れ部分 PII が未 redact で
// 外部送信され得た。buildAIInput は「full SQL を redact してから truncate」する。

// buildAIInput は境界に跨る PII を [CC] に redact し、生のカード桁を残さない。
func TestM1c_BuildAIInput_BoundaryPIIRedacted(t *testing.T) {
	t.Setenv("GATEKEEPER_AI_PII_REDACTION", "true")
	ai.ResetPIIRedactionForTesting()
	defer ai.ResetPIIRedactionForTesting()

	// 200 字目あたりにクレジットカードが来るようにパディング。
	// 旧実装ではこの位置の CC が truncate で桁切れし未マスクのまま送られた。
	card := "4111111111111111"
	pad := strings.Repeat("x", 190) // CC が ~200 字境界に跨る位置に来る
	sql := "SELECT * FROM t WHERE note='" + pad + "' AND cc='" + card + "'"

	got := buildAIInput([]byte(sql))

	if strings.Contains(got, card) {
		t.Fatalf("M1-c LEAK: raw card number present in AI input (redact-before-truncate failed):\n%q", got)
	}
	if !strings.Contains(got, "[CC]") {
		t.Errorf("expected [CC] placeholder in AI input, got:\n%q", got)
	}
}

// email が境界に跨っても生 email を漏らさない。
func TestM1c_BuildAIInput_BoundaryEmailRedacted(t *testing.T) {
	t.Setenv("GATEKEEPER_AI_PII_REDACTION", "true")
	ai.ResetPIIRedactionForTesting()
	defer ai.ResetPIIRedactionForTesting()

	pad := strings.Repeat("y", 195)
	sql := "SELECT '" + pad + "' , email='victim@example.com' FROM users"

	got := buildAIInput([]byte(sql))
	if strings.Contains(got, "victim@example.com") {
		t.Fatalf("M1-c LEAK: raw email present in AI input:\n%q", got)
	}
	if !strings.Contains(got, "[EMAIL]") {
		t.Errorf("expected [EMAIL] placeholder, got:\n%q", got)
	}
}

// truncate は redaction 後に行われるため、出力長は maxAIInputChars + ellipsis 程度に
// 収まる (full SQL が巨大でもトークン消費が無制限に増えない)。
func TestM1c_BuildAIInput_TruncatesAfterRedaction(t *testing.T) {
	t.Setenv("GATEKEEPER_AI_PII_REDACTION", "true")
	ai.ResetPIIRedactionForTesting()
	defer ai.ResetPIIRedactionForTesting()

	huge := "SELECT '" + strings.Repeat("z", maxAIInputChars*2) + "' FROM t"
	got := buildAIInput([]byte(huge))

	// rune 数で maxAIInputChars(+ellipsis) 以下であること。
	if n := len([]rune(got)); n > maxAIInputChars+1 {
		t.Errorf("AI input rune len=%d, want <= %d (+1 ellipsis)", n, maxAIInputChars+1)
	}
}

// 回帰: PII の無い通常クエリは redaction で壊れず、そのまま渡る。
func TestM1c_BuildAIInput_InnocentQueryUnchanged(t *testing.T) {
	t.Setenv("GATEKEEPER_AI_PII_REDACTION", "true")
	ai.ResetPIIRedactionForTesting()
	defer ai.ResetPIIRedactionForTesting()

	sql := "SELECT id, name FROM products WHERE price > 100"
	got := buildAIInput([]byte(sql))
	if got != sql {
		t.Errorf("innocent query altered: got %q, want %q", got, sql)
	}
}

// runAIAnalysis に渡る aiInput が redact 済みであることの統合確認:
// MockAnalyzer が受け取った文字列に生 PII が無いこと。
func TestM1c_RunAIAnalysis_ReceivesRedactedInput(t *testing.T) {
	t.Setenv("GATEKEEPER_AI_PII_REDACTION", "true")
	ai.ResetPIIRedactionForTesting()
	defer ai.ResetPIIRedactionForTesting()

	var captured string
	analyzer := &ai.MockAnalyzer{
		ReportFunc: func(q string) (ai.RiskReport, error) {
			captured = q
			return ai.RiskReport{Score: 5, Reason: "mock"}, nil
		},
	}
	interceptor := NewApprovalInterceptor(0, WithAnalyzer(analyzer))

	card := "4111111111111111"
	sql := "SELECT * FROM t WHERE cc='" + card + "'"
	aiInput := buildAIInput([]byte(sql))

	data := []byte(sql)
	req := &queryRequest{
		data:    data,
		ctx:     ConnectionContext{DBUser: "u"},
		sqlBody: data,
		action:  classifyAction(data),
	}
	_ = interceptor.runAIAnalysis(req, "id", aiInput, "preview")

	if captured == "" {
		t.Fatal("analyzer was not called")
	}
	if strings.Contains(captured, card) {
		t.Fatalf("M1-c LEAK: analyzer received raw card number: %q", captured)
	}
}
