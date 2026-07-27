package ai

import (
	"os"
	"testing"
)

// TestMain は ai パッケージの全テスト実行前にグローバルなテストフックを
// 仕込む。
//
// 既存の client_test.go / model_override_test.go / prompt_override_test.go は
// httptest.NewServer (127.0.0.1 を listen) を多数使う。M1-a の修正で外部 provider
// (OpenAI/Anthropic/Gemini) は httpx.SafeTransport で loopback dial をブロックする
// ようになったため、テストでは testAllowPrivateEndpoint=true にして loopback を
// 許容する。これにより各テストの NewClient(...) 呼び出しに option を足さずに済む。
//
// 本番コードはこのフックを触らないので、外部 provider は SafeTransport を
// 使い続ける (SSRF 防御は production で常時有効)。
func TestMain(m *testing.M) {
	testAllowPrivateEndpoint = true
	os.Exit(m.Run())
}
