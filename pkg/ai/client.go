package ai

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
)

const (
	defaultOpenAIEndpoint = "https://api.openai.com/v1/chat/completions"
	defaultOpenAIModel    = "gpt-4o-mini"
)

// Client はOpenAI互換APIを使ったAnalyzer実装。
type Client struct {
	apiKey       string
	endpoint     string
	model        string        // provider default model (const)
	modelFn      func() string // ENT-S2: per-call model override resolver ("" = use default)
	systemPrompt func() string
	httpClient   *http.Client
}

// NewClient は新しい Client を生成する。
func NewClient(apiKey string, opts ...Option) *Client {
	o := applyOptions(opts)
	c := &Client{
		apiKey:       apiKey,
		endpoint:     defaultOpenAIEndpoint,
		model:        defaultOpenAIModel,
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
// resolver が override を返せばそれ、空なら provider 既定モデル。
func (c *Client) effectiveModel() string {
	if m := c.modelFn(); m != "" {
		return m
	}
	return c.model
}

// Model はクライアントに現在設定されているモデル名を返す。
func (c *Client) Model() string {
	return c.effectiveModel()
}

// chatRequest はOpenAI Chat Completions APIのリクエストボディ。
type chatRequest struct {
	Model    string        `json:"model"`
	Messages []chatMessage `json:"messages"`
}

type chatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

// chatResponse はOpenAI Chat Completions APIのレスポンスボディ。
type chatResponse struct {
	Choices []struct {
		Message struct {
			Content string `json:"content"`
		} `json:"message"`
	} `json:"choices"`
	Error *struct {
		Message string `json:"message"`
	} `json:"error"`
}

// AnalyzeSQL はSQL文のリスクをAIで分析する。
func (c *Client) AnalyzeSQL(query string) (RiskReport, error) {
	sanitized := SanitizeSQLForAnalysis(query)
	reqBody := chatRequest{
		Model: c.effectiveModel(),
		Messages: []chatMessage{
			{Role: "system", Content: c.systemPrompt()},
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
	req.Header.Set("Authorization", "Bearer "+c.apiKey)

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

	var chatResp chatResponse
	if err := json.Unmarshal(respBody, &chatResp); err != nil {
		return RiskReport{}, fmt.Errorf("failed to parse API response: %w", err)
	}

	if chatResp.Error != nil {
		return RiskReport{}, fmt.Errorf("API error: %s", chatResp.Error.Message)
	}

	if len(chatResp.Choices) == 0 {
		return RiskReport{}, fmt.Errorf("API returned no choices")
	}

	content := chatResp.Choices[0].Message.Content

	var report RiskReport
	if err := json.Unmarshal([]byte(content), &report); err != nil {
		return RiskReport{}, fmt.Errorf("failed to parse AI risk report: %w", err)
	}

	// スコアの範囲チェック
	if report.Score < 0 || report.Score > 100 {
		return RiskReport{}, fmt.Errorf("AI returned score out of range: %d", report.Score)
	}

	return report, nil
}
