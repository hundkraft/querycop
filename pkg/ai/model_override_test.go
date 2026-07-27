package ai

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// ENT-S2: WithModelFn wires a per-call model-override resolver so the
// custom model (and its runtime license re-gate) flows into each
// provider's request. An empty resolver result means "use the provider
// default model".

func TestApplyOptions_DefaultModelFn(t *testing.T) {
	o := applyOptions(nil)
	if o.ModelFn == nil {
		t.Fatal("applyOptions must default ModelFn to a non-nil resolver")
	}
	if got := o.ModelFn(); got != "" {
		t.Errorf("default ModelFn returned %q, want empty (use provider default)", got)
	}
}

func TestWithModel_StaticStillWorks(t *testing.T) {
	// Library embedders using WithModel(string) must keep getting that
	// model on the wire (backward compat).
	o := applyOptions([]Option{WithModel("my-static-model")})
	if got := o.ModelFn(); got != "my-static-model" {
		t.Errorf("WithModel static path: ModelFn()=%q, want my-static-model", got)
	}
}

func TestOpenAIClient_EmptyResolverUsesProviderDefault(t *testing.T) {
	var gotModel string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var req chatRequest
		_ = json.Unmarshal(body, &req)
		gotModel = req.Model
		json.NewEncoder(w).Encode(map[string]interface{}{
			"choices": []map[string]interface{}{
				{"message": map[string]string{"content": `{"score":1,"reason":"x"}`}},
			},
		})
	}))
	defer server.Close()

	// Resolver returns "" → provider default model must be used.
	client := NewClient("k", WithEndpoint(server.URL), WithModelFn(func() string { return "" }))
	if _, err := client.AnalyzeSQL("SELECT 1"); err != nil {
		t.Fatal(err)
	}
	if gotModel != defaultOpenAIModel {
		t.Errorf("model on wire = %q, want provider default %q", gotModel, defaultOpenAIModel)
	}
}

func TestOpenAIClient_ResolverOverridesModel(t *testing.T) {
	const custom = "gpt-4o-custom"
	var gotModel string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var req chatRequest
		_ = json.Unmarshal(body, &req)
		gotModel = req.Model
		json.NewEncoder(w).Encode(map[string]interface{}{
			"choices": []map[string]interface{}{
				{"message": map[string]string{"content": `{"score":1,"reason":"x"}`}},
			},
		})
	}))
	defer server.Close()

	client := NewClient("k", WithEndpoint(server.URL), WithModelFn(func() string { return custom }))
	if _, err := client.AnalyzeSQL("SELECT 1"); err != nil {
		t.Fatal(err)
	}
	if gotModel != custom {
		t.Errorf("model on wire = %q, want custom %q", gotModel, custom)
	}
}

func TestGeminiClient_ResolverOverridesModelInURL(t *testing.T) {
	const custom = "gemini-2.5-pro-custom"
	var gotPath string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		json.NewEncoder(w).Encode(map[string]interface{}{
			"candidates": []map[string]interface{}{
				{"content": map[string]interface{}{"parts": []map[string]string{{"text": `{"score":1,"reason":"x"}`}}}},
			},
		})
	}))
	defer server.Close()

	client := NewGeminiClient("k", WithEndpoint(server.URL), WithModelFn(func() string { return custom }))
	if _, err := client.AnalyzeSQL("SELECT 1"); err != nil {
		t.Fatal(err)
	}
	// Gemini puts the model in the URL path: /models/<model>:generateContent
	if !strings.Contains(gotPath, custom) {
		t.Errorf("request path %q must contain custom model %q", gotPath, custom)
	}
}

// TestModelResolver_PerCallReEvaluation proves the model resolver is
// consulted on every call (runtime re-gate).
func TestModelResolver_PerCallReEvaluation(t *testing.T) {
	const custom = "premium-model"
	enabled := true
	var seen []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var req chatRequest
		_ = json.Unmarshal(body, &req)
		seen = append(seen, req.Model)
		json.NewEncoder(w).Encode(map[string]interface{}{
			"choices": []map[string]interface{}{
				{"message": map[string]string{"content": `{"score":1,"reason":"x"}`}},
			},
		})
	}))
	defer server.Close()

	client := NewClient("k", WithEndpoint(server.URL), WithModelFn(func() string {
		if enabled {
			return custom
		}
		return ""
	}))
	if _, err := client.AnalyzeSQL("SELECT 1"); err != nil {
		t.Fatal(err)
	}
	enabled = false // simulate downgrade between calls
	if _, err := client.AnalyzeSQL("SELECT 2"); err != nil {
		t.Fatal(err)
	}
	if len(seen) != 2 || seen[0] != custom || seen[1] != defaultOpenAIModel {
		t.Errorf("expected per-call [%q %q], got %v", custom, defaultOpenAIModel, seen)
	}
}
