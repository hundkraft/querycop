package ai

import (
	"testing"
)

func TestNewAnalyzer_OpenAI(t *testing.T) {
	a, err := NewAnalyzer(ProviderOpenAI, "test-key")
	if err != nil {
		t.Fatal(err)
	}
	if a == nil {
		t.Fatal("expected non-nil analyzer")
	}
	// 型アサーションで *Client であることを確認
	if _, ok := a.(*Client); !ok {
		t.Errorf("expected *Client, got %T", a)
	}
}

func TestNewAnalyzer_Anthropic(t *testing.T) {
	a, err := NewAnalyzer(ProviderAnthropic, "test-key")
	if err != nil {
		t.Fatal(err)
	}
	if a == nil {
		t.Fatal("expected non-nil analyzer")
	}
	if _, ok := a.(*AnthropicClient); !ok {
		t.Errorf("expected *AnthropicClient, got %T", a)
	}
}

func TestNewAnalyzer_Gemini(t *testing.T) {
	a, err := NewAnalyzer(ProviderGemini, "test-key")
	if err != nil {
		t.Fatal(err)
	}
	if a == nil {
		t.Fatal("expected non-nil analyzer")
	}
	if _, ok := a.(*GeminiClient); !ok {
		t.Errorf("expected *GeminiClient, got %T", a)
	}
}

func TestNewAnalyzer_Ollama(t *testing.T) {
	a, err := NewAnalyzer(ProviderOllama, "")
	if err != nil {
		t.Fatal(err)
	}
	if a == nil {
		t.Fatal("expected non-nil analyzer")
	}
	if _, ok := a.(*OllamaClient); !ok {
		t.Errorf("expected *OllamaClient, got %T", a)
	}
}

func TestNewAnalyzer_UnknownProvider(t *testing.T) {
	_, err := NewAnalyzer("unknown", "key")
	if err == nil {
		t.Fatal("expected error for unknown provider")
	}
}

func TestNewAnalyzer_WithOptions(t *testing.T) {
	a, err := NewAnalyzer(ProviderOpenAI, "test-key",
		WithModel("gpt-4"), WithEndpoint("http://custom:8080/v1"))
	if err != nil {
		t.Fatal(err)
	}
	if a == nil {
		t.Fatal("expected non-nil analyzer")
	}
	client, ok := a.(*Client)
	if !ok {
		t.Fatalf("expected *Client, got %T", a)
	}
	if client.Model() != "gpt-4" {
		t.Errorf("expected model gpt-4, got %s", client.Model())
	}
}

func TestNewAnalyzer_AllProvidersImplementAnalyzer(t *testing.T) {
	// コンパイル時インターフェース準拠チェック
	var _ Analyzer = (*Client)(nil)
	var _ Analyzer = (*AnthropicClient)(nil)
	var _ Analyzer = (*GeminiClient)(nil)
	var _ Analyzer = (*OllamaClient)(nil)
}

func TestNewAnalyzer_AnthropicWithOptions(t *testing.T) {
	a, err := NewAnalyzer(ProviderAnthropic, "test-key",
		WithModel("claude-3-haiku"), WithEndpoint("http://custom:9090/v1/messages"))
	if err != nil {
		t.Fatal(err)
	}
	client, ok := a.(*AnthropicClient)
	if !ok {
		t.Fatalf("expected *AnthropicClient, got %T", a)
	}
	if client.Model() != "claude-3-haiku" {
		t.Errorf("expected model claude-3-haiku, got %s", client.Model())
	}
}

func TestNewAnalyzer_GeminiWithOptions(t *testing.T) {
	a, err := NewAnalyzer(ProviderGemini, "test-key",
		WithModel("gemini-pro"), WithEndpoint("http://custom:7070"))
	if err != nil {
		t.Fatal(err)
	}
	client, ok := a.(*GeminiClient)
	if !ok {
		t.Fatalf("expected *GeminiClient, got %T", a)
	}
	if client.Model() != "gemini-pro" {
		t.Errorf("expected model gemini-pro, got %s", client.Model())
	}
}

func TestNewAnalyzer_OllamaWithOptions(t *testing.T) {
	a, err := NewAnalyzer(ProviderOllama, "",
		WithModel("codellama"), WithEndpoint("http://custom:11434"))
	if err != nil {
		t.Fatal(err)
	}
	client, ok := a.(*OllamaClient)
	if !ok {
		t.Fatalf("expected *OllamaClient, got %T", a)
	}
	if client.Model() != "codellama" {
		t.Errorf("expected model codellama, got %s", client.Model())
	}
}
