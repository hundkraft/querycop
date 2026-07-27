package ai

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
)

const (
	defaultAnthropicEndpoint = "https://api.anthropic.com/v1/messages"
	defaultAnthropicModel    = "claude-sonnet-4-20250514"
	anthropicVersion         = "2023-06-01"
)

// AnthropicClient はAnthropic Messages APIを使ったAnalyzer実装。
type AnthropicClient struct {
	apiKey       string
	endpoint     string
	model        string        // provider default model (const)
	modelFn      func() string // ENT-S2: per-call model override resolver ("" = use default)
	systemPrompt func() string
	httpClient   *http.Client
}

// NewAnthropicClient は新しい AnthropicClient を生成する。
func NewAnthropicClient(apiKey string, opts ...Option) *AnthropicClient {
	o := applyOptions(opts)
	c := &AnthropicClient{
		apiKey:       apiKey,
		endpoint:     defaultAnthropicEndpoint,
		model:        defaultAnthropicModel,
		modelFn:      o.ModelFn,
		systemPrompt: o.SystemPromptFn,
		// 外部 provider: SSRF 防御 (SafeTransport) + redirect 禁止。
		httpClient: buildHTTPClient(o),
	}
	if ep, ok := validatedEndpoint(o.Endpoint); ok {
		c.endpoint = ep
	}
	return c
}

// effectiveModel は AnalyzeSQL ごとに解決されるモデル名を返す。
func (c *AnthropicClient) effectiveModel() string {
	if m := c.modelFn(); m != "" {
		return m
	}
	return c.model
}

// Model はクライアントに現在設定されているモデル名を返す。
func (c *AnthropicClient) Model() string {
	return c.effectiveModel()
}

// anthropicRequest はAnthropic Messages APIのリクエストボディ。
type anthropicRequest struct {
	Model     string             `json:"model"`
	MaxTokens int                `json:"max_tokens"`
	System    string             `json:"system"`
	Messages  []anthropicMessage `json:"messages"`
}

type anthropicMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

// anthropicResponse はAnthropic Messages APIのレスポンスボディ。
type anthropicResponse struct {
	Content []struct {
		Text string `json:"text"`
	} `json:"content"`
	Error *struct {
		Message string `json:"message"`
	} `json:"error"`
}

// AnalyzeSQL はSQL文のリスクをAIで分析する。
func (c *AnthropicClient) AnalyzeSQL(query string) (RiskReport, error) {
	sanitized := SanitizeSQLForAnalysis(query)
	reqBody := anthropicRequest{
		Model:     c.effectiveModel(),
		MaxTokens: 256,
		System:    c.systemPrompt(),
		Messages: []anthropicMessage{
			{Role: "user", Content: sanitized},
		},
	}

	bodyBytes, err := json.Marshal(reqBody)
	if err != nil {
		return RiskReport{}, fmt.Errorf("failed to marshal request: %w", err)
	}

	req, err := http.NewRequest("POST", c.endpoint, bytes.NewReader(bodyBytes))
	if err != nil {
		return RiskReport{}, fmt.Errorf("failed to create request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("x-api-key", c.apiKey)
	req.Header.Set("anthropic-version", anthropicVersion)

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

	var anthropicResp anthropicResponse
	if err := json.Unmarshal(respBody, &anthropicResp); err != nil {
		return RiskReport{}, fmt.Errorf("failed to parse API response: %w", err)
	}

	if anthropicResp.Error != nil {
		return RiskReport{}, fmt.Errorf("API error: %s", anthropicResp.Error.Message)
	}

	if len(anthropicResp.Content) == 0 {
		return RiskReport{}, fmt.Errorf("API returned no content")
	}

	content := anthropicResp.Content[0].Text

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
