package ai

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
)

const (
	defaultGeminiEndpoint = "https://generativelanguage.googleapis.com/v1beta"
	defaultGeminiModel    = "gemini-2.0-flash"
)

// GeminiClient はGoogle Gemini APIを使ったAnalyzer実装。
type GeminiClient struct {
	apiKey       string
	endpoint     string
	model        string        // provider default model (const)
	modelFn      func() string // ENT-S2: per-call model override resolver ("" = use default)
	systemPrompt func() string
	httpClient   *http.Client
}

// NewGeminiClient は新しい GeminiClient を生成する。
func NewGeminiClient(apiKey string, opts ...Option) *GeminiClient {
	o := applyOptions(opts)
	c := &GeminiClient{
		apiKey:       apiKey,
		endpoint:     defaultGeminiEndpoint,
		model:        defaultGeminiModel,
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
func (c *GeminiClient) effectiveModel() string {
	if m := c.modelFn(); m != "" {
		return m
	}
	return c.model
}

// Model はクライアントに現在設定されているモデル名を返す。
func (c *GeminiClient) Model() string {
	return c.effectiveModel()
}

// geminiRequest はGemini APIのリクエストボディ。
type geminiRequest struct {
	SystemInstruction *geminiContent  `json:"system_instruction,omitempty"`
	Contents          []geminiContent `json:"contents"`
}

type geminiContent struct {
	Parts []geminiPart `json:"parts"`
}

type geminiPart struct {
	Text string `json:"text"`
}

// geminiResponse はGemini APIのレスポンスボディ。
type geminiResponse struct {
	Candidates []struct {
		Content struct {
			Parts []struct {
				Text string `json:"text"`
			} `json:"parts"`
		} `json:"content"`
	} `json:"candidates"`
	Error *struct {
		Message string `json:"message"`
	} `json:"error"`
}

// AnalyzeSQL はSQL文のリスクをAIで分析する。
func (c *GeminiClient) AnalyzeSQL(query string) (RiskReport, error) {
	sanitized := SanitizeSQLForAnalysis(query)
	reqBody := geminiRequest{
		SystemInstruction: &geminiContent{
			Parts: []geminiPart{{Text: c.systemPrompt()}},
		},
		Contents: []geminiContent{
			{Parts: []geminiPart{{Text: sanitized}}},
		},
	}

	bodyBytes, err := json.Marshal(reqBody)
	if err != nil {
		return RiskReport{}, fmt.Errorf("failed to marshal request: %w", err)
	}

	url := fmt.Sprintf("%s/models/%s:generateContent", c.endpoint, c.effectiveModel())

	req, err := http.NewRequest("POST", url, bytes.NewReader(bodyBytes))
	if err != nil {
		return RiskReport{}, fmt.Errorf("failed to create request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("x-goog-api-key", c.apiKey)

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

	var geminiResp geminiResponse
	if err := json.Unmarshal(respBody, &geminiResp); err != nil {
		return RiskReport{}, fmt.Errorf("failed to parse API response: %w", err)
	}

	if geminiResp.Error != nil {
		return RiskReport{}, fmt.Errorf("API error: %s", geminiResp.Error.Message)
	}

	if len(geminiResp.Candidates) == 0 ||
		len(geminiResp.Candidates[0].Content.Parts) == 0 {
		return RiskReport{}, fmt.Errorf("API returned no content")
	}

	content := geminiResp.Candidates[0].Content.Parts[0].Text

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
