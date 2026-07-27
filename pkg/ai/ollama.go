package ai

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
)

const (
	defaultOllamaEndpoint = "http://localhost:11434"
	defaultOllamaModel    = "llama3.2"
)

// OllamaClient はOllama APIを使ったAnalyzer実装。
// ローカル実行のためAPIキーは不要。
type OllamaClient struct {
	endpoint     string
	model        string        // provider default model (const)
	modelFn      func() string // ENT-S2: per-call model override resolver ("" = use default)
	systemPrompt func() string
	httpClient   *http.Client
}

// NewOllamaClient は新しい OllamaClient を生成する。
//
// SSRF 例外 (M1-a): Ollama だけが loopback / private アドレスへの接続を許容する。
// Ollama はローカル推論サーバ (既定 http://localhost:11434) へ「正規に」接続する
// 用途なので、外部 provider と違い httpx.SafeTransport で private-IP をブロックしては
// ならない。ここで withAllowPrivateEndpoint() を先頭に差し込み、buildHTTPClient が
// httpx.LoopbackTransport を選ぶようにする (private 許容)。利用者の opts では off に
// できない (先頭に置くだけなので後続では上書きされない = 常に private 許容)。
// ただし redirect 追従は他 provider と同様 BlockRedirects で禁止する。
func NewOllamaClient(opts ...Option) *OllamaClient {
	// withAllowPrivateEndpoint を先頭に置く: Ollama は常に private 許容。
	o := applyOptions(append([]Option{withAllowPrivateEndpoint()}, opts...))
	c := &OllamaClient{
		endpoint:     defaultOllamaEndpoint,
		model:        defaultOllamaModel,
		modelFn:      o.ModelFn,
		systemPrompt: o.SystemPromptFn,
		// Ollama だけ private 許容 (LoopbackTransport)。詳細は上のコメント参照。
		httpClient: buildHTTPClient(o),
	}
	if ep, ok := validatedEndpoint(o.Endpoint); ok {
		c.endpoint = ep
	}
	return c
}

// effectiveModel は AnalyzeSQL ごとに解決されるモデル名を返す。
func (c *OllamaClient) effectiveModel() string {
	if m := c.modelFn(); m != "" {
		return m
	}
	return c.model
}

// Model はクライアントに現在設定されているモデル名を返す。
func (c *OllamaClient) Model() string {
	return c.effectiveModel()
}

// ollamaRequest はOllama APIのリクエストボディ。
type ollamaRequest struct {
	Model  string `json:"model"`
	Prompt string `json:"prompt"`
	Stream bool   `json:"stream"`
}

// ollamaResponse はOllama APIのレスポンスボディ。
type ollamaResponse struct {
	Response string `json:"response"`
	Error    string `json:"error,omitempty"`
}

// AnalyzeSQL はSQL文のリスクをAIで分析する。
func (c *OllamaClient) AnalyzeSQL(query string) (RiskReport, error) {
	sanitized := SanitizeSQLForAnalysis(query)
	prompt := c.systemPrompt() + "\n\nSQL: " + sanitized

	reqBody := ollamaRequest{
		Model:  c.effectiveModel(),
		Prompt: prompt,
		Stream: false,
	}

	bodyBytes, err := json.Marshal(reqBody)
	if err != nil {
		return RiskReport{}, fmt.Errorf("failed to marshal request: %w", err)
	}

	url := c.endpoint + "/api/generate"

	req, err := http.NewRequest("POST", url, bytes.NewReader(bodyBytes))
	if err != nil {
		return RiskReport{}, fmt.Errorf("failed to create request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return RiskReport{}, fmt.Errorf("API request failed: %w", err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, MaxAIResponseSize))
	if err != nil {
		return RiskReport{}, fmt.Errorf("failed to read response: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		return RiskReport{}, fmt.Errorf("AI API returned non-OK status: %d", resp.StatusCode)
	}

	var ollamaResp ollamaResponse
	if err := json.Unmarshal(respBody, &ollamaResp); err != nil {
		return RiskReport{}, fmt.Errorf("failed to parse API response: %w", err)
	}

	if ollamaResp.Error != "" {
		return RiskReport{}, fmt.Errorf("API error: %s", ollamaResp.Error)
	}

	content := ollamaResp.Response

	var report RiskReport
	if err := json.Unmarshal([]byte(content), &report); err != nil {
		return RiskReport{}, fmt.Errorf("failed to parse risk report from AI response: %w (content: %s)", err, content)
	}

	// スコアの範囲チェック
	if report.Score < 0 || report.Score > 100 {
		return RiskReport{}, fmt.Errorf("AI returned score out of range: %d", report.Score)
	}

	return report, nil
}
