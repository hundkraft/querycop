package ai

import (
	"net/http"

	"github.com/hundkraft/querycop/pkg/httpx"
)

// buildHTTPClient は AI provider クライアント用の *http.Client を組み立てる。
//
// SSRF 対策 (M1-a):
//   - 外部 provider (OpenAI / Anthropic / Gemini): httpx.SafeTransport を使う。
//     DNS 解決結果が private / loopback / link-local (IMDS 169.254.169.254 を
//     含む) なら dial をブロックする。
//   - Ollama だけ private 許容: o.allowPrivateEndpoint=true のとき
//     httpx.LoopbackTransport を使う。Ollama はローカル推論サーバ
//     (http://localhost:11434) へ「正規に」接続するため SafeTransport で
//     潰してはならない。この private 許容は Ollama 構築箇所 (および httptest を
//     使うテスト) だけが opt-in する明示的な分離。
//   - いずれの場合も redirect 追従を禁止する (httpx.BlockRedirects)。正規/侵害
//     endpoint が 302 で内部アドレスへ誘導しても追従しない。
//
// Timeout は http.Client 全体のデッドラインとして使い、同じ値を dial timeout に
// も渡す (従来挙動の維持)。
func buildHTTPClient(o Options) *http.Client {
	allowPrivate := o.allowPrivateEndpoint || testAllowPrivateEndpoint
	var transport http.RoundTripper
	if allowPrivate {
		// Ollama だけがここを通る (private/loopback 許容)。
		transport = httpx.LoopbackTransport(o.Timeout)
	} else {
		// 外部 provider は SSRF 防御付き。
		transport = httpx.SafeTransport(o.Timeout)
	}
	return &http.Client{
		Timeout:       o.Timeout,
		Transport:     transport,
		CheckRedirect: httpx.BlockRedirects, // redirect 追従禁止 (private/外部とも)
	}
}

// testAllowPrivateEndpoint は **テスト専用** のグローバル override。本番は常に
// false。これが true のとき buildHTTPClient は (外部 provider であっても)
// LoopbackTransport を選び private/loopback 接続を許容する。
//
// 理由: client_test.go 等の既存テストは httptest.NewServer (127.0.0.1 を listen)
// を多数使うため、外部 provider クライアントに対しても loopback dial を許す必要が
// ある。各テスト呼び出し箇所に option を足すと ~40 箇所の変更になり diff が
// 騒がしいので、ai パッケージのテストは TestMain (main_test.go) で一度だけ
// これを true にする。
//
// 重要: production コードからは絶対に true にしないこと。本番の外部 provider は
// SafeTransport (SSRF 防御) を使い続ける — これがこの修正の核心の不変条件。
var testAllowPrivateEndpoint = false
