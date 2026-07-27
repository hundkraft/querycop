package ai

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// M1-a 回帰テスト: AI クライアントの SSRF 対策。
//
//   - 外部 provider (OpenAI/Anthropic/Gemini) は httpx.SafeTransport で
//     private / loopback / IMDS をブロックする。
//   - Ollama だけ loopback を許容する (localhost 推論)。
//   - 全 provider で HTTP リダイレクト追従を禁止する。
//   - WithEndpoint は http/https 以外の scheme を無視し既定へフォールバックする。

// withProductionTransport は testAllowPrivateEndpoint を一時的に false にして、
// 本番と同じ SafeTransport 経路を検証できるようにする。TestMain は既定で true に
// しているので、SSRF ブロックを確かめるテストはこのヘルパで囲む。
func withProductionTransport(t *testing.T) {
	t.Helper()
	prev := testAllowPrivateEndpoint
	testAllowPrivateEndpoint = false
	t.Cleanup(func() { testAllowPrivateEndpoint = prev })
}

// 外部 provider (OpenAI) は SafeTransport で IMDS への接続をブロックする。
func TestM1a_OpenAIClient_BlocksIMDS(t *testing.T) {
	withProductionTransport(t)
	client := NewClient("key", WithEndpoint("http://169.254.169.254/latest/meta-data/"), WithTimeout(2*time.Second))
	_, err := client.AnalyzeSQL("SELECT 1")
	if err == nil {
		t.Fatal("expected SafeTransport to block IMDS, got nil error")
	}
	if !strings.Contains(err.Error(), "ssrf:") {
		t.Errorf("expected ssrf-prefixed error, got %v", err)
	}
}

// 外部 provider (Anthropic/Gemini) も同様に private へ出ない。
func TestM1a_ExternalClients_BlockPrivate(t *testing.T) {
	withProductionTransport(t)
	for _, tc := range []struct {
		name string
		run  func() error
	}{
		{"anthropic", func() error {
			c := NewAnthropicClient("key", WithEndpoint("http://10.0.0.1/v1/messages"), WithTimeout(2*time.Second))
			_, err := c.AnalyzeSQL("SELECT 1")
			return err
		}},
		{"gemini", func() error {
			c := NewGeminiClient("key", WithEndpoint("http://192.168.0.1/v1beta"), WithTimeout(2*time.Second))
			_, err := c.AnalyzeSQL("SELECT 1")
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.run()
			if err == nil {
				t.Fatal("expected SafeTransport to block private address")
			}
			if !strings.Contains(err.Error(), "ssrf:") {
				t.Errorf("expected ssrf-prefixed error, got %v", err)
			}
		})
	}
}

// リダイレクト追従禁止: 正規 endpoint が 302 で内部アドレスへ誘導しても従わない。
// 追従しない結果、Client は 302 レスポンスをそのまま返し、クライアントは
// non-OK status として弾く (AnalyzeSQL がエラーを返す)。
func TestM1a_OpenAIClient_DoesNotFollowRedirect(t *testing.T) {
	// このテストは redirect 追従禁止 (CheckRedirect) の検証なので、loopback への
	// 初回接続は許可 (testAllowPrivateEndpoint=true / TestMain 既定) のままでよい。
	redirected := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/evil" {
			redirected = true // ここに到達したら追従してしまっている
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"{\"score\":0}"}}]}`))
			return
		}
		// 初回: 内部 (loopback) の別パスへ 302。追従されてはならない。
		http.Redirect(w, r, "http://169.254.169.254/evil", http.StatusFound)
	}))
	defer srv.Close()

	client := NewClient("key", WithEndpoint(srv.URL), WithTimeout(2*time.Second))
	_, err := client.AnalyzeSQL("SELECT 1")
	if err == nil {
		t.Fatal("expected error (302 not followed → non-OK status)")
	}
	if redirected {
		t.Fatal("M1-a: client followed the redirect to IMDS path (CheckRedirect not wired)")
	}
	// 302 を受け取って non-OK として弾いていること。
	if !strings.Contains(err.Error(), "302") && !strings.Contains(err.Error(), "non-OK") {
		t.Errorf("expected non-OK/302 status error (redirect not followed), got %v", err)
	}
}

// Ollama は loopback を許容する (localhost 推論)。本番設定 (hook off) でも
// LoopbackTransport が選ばれるため httptest (127.0.0.1) に接続できる。
func TestM1a_OllamaClient_AllowsLoopback(t *testing.T) {
	withProductionTransport(t) // 外部 provider はブロックされる設定下で...
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"response":"{\"score\":42,\"reason\":\"ok\"}"}`))
	}))
	defer srv.Close()

	// ...Ollama だけは loopback (127.0.0.1) へ正常接続できること。
	client := NewOllamaClient(WithEndpoint(srv.URL), WithTimeout(2*time.Second))
	report, err := client.AnalyzeSQL("SELECT 1")
	if err != nil {
		t.Fatalf("Ollama must reach loopback even with SSRF on for external: %v", err)
	}
	if report.Score != 42 {
		t.Errorf("expected score 42 from Ollama, got %d", report.Score)
	}
}

// 対比: 同じ本番設定下で外部 provider (OpenAI) は loopback をブロックする。
// 「Ollama だけ private 許容」の分離が効いていることの確認。
func TestM1a_ExternalClientBlocksLoopback_OllamaSeparation(t *testing.T) {
	withProductionTransport(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"{\"score\":0}"}}]}`))
	}))
	defer srv.Close()

	client := NewClient("key", WithEndpoint(srv.URL), WithTimeout(2*time.Second))
	_, err := client.AnalyzeSQL("SELECT 1")
	if err == nil {
		t.Fatal("external OpenAI client must block loopback under SafeTransport")
	}
	if !strings.Contains(err.Error(), "ssrf:") {
		t.Errorf("expected ssrf-prefixed error, got %v", err)
	}
}

// WithEndpoint の scheme 検証: http/https 以外は無視し provider 既定へフォールバック。
func TestM1a_EndpointSchemeValidation(t *testing.T) {
	cases := []struct {
		name      string
		endpoint  string
		wantValid bool
	}{
		{"https_ok", "https://api.example.com/v1", true},
		{"http_ok", "http://api.example.com/v1", true},
		{"file_rejected", "file:///etc/passwd", false},
		{"gopher_rejected", "gopher://evil/", false},
		{"no_scheme_rejected", "api.example.com/v1", false},
		{"empty_kept_default", "", false},
		{"scheme_no_host", "https://", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ep, ok := validatedEndpoint(c.endpoint)
			if ok != c.wantValid {
				t.Errorf("validatedEndpoint(%q) ok=%v, want %v", c.endpoint, ok, c.wantValid)
			}
			if !ok && ep != "" {
				t.Errorf("validatedEndpoint(%q) returned non-empty endpoint %q when invalid", c.endpoint, ep)
			}
		})
	}
}

// 不正 scheme を WithEndpoint に渡しても client は既定 endpoint を保持する。
func TestM1a_InvalidSchemeKeepsDefaultEndpoint(t *testing.T) {
	client := NewClient("key", WithEndpoint("file:///etc/passwd"))
	if client.endpoint != defaultOpenAIEndpoint {
		t.Errorf("invalid scheme endpoint should fall back to default %q, got %q", defaultOpenAIEndpoint, client.endpoint)
	}
}
