package ai

import "fmt"

// Provider はLLMプロバイダーを識別する文字列型。
type Provider string

const (
	ProviderOpenAI    Provider = "openai"
	ProviderAnthropic Provider = "anthropic"
	ProviderGemini    Provider = "gemini"
	ProviderOllama    Provider = "ollama"
)

// NewAnalyzer は指定されたプロバイダーに対応するAnalyzerを生成するFactoryメソッド。
func NewAnalyzer(provider Provider, apiKey string, opts ...Option) (Analyzer, error) {
	switch provider {
	case ProviderOpenAI:
		return NewClient(apiKey, opts...), nil
	case ProviderAnthropic:
		return NewAnthropicClient(apiKey, opts...), nil
	case ProviderGemini:
		return NewGeminiClient(apiKey, opts...), nil
	case ProviderOllama:
		return NewOllamaClient(opts...), nil // Ollamaはローカルなのでapikey不要
	default:
		return nil, fmt.Errorf("unknown AI provider: %q (supported: openai, anthropic, gemini, ollama)", provider)
	}
}
