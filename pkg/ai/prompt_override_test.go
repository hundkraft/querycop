package ai

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

// ENT-S1: WithSystemPrompt wires a per-call resolver so the custom
// prompt (and its runtime license re-gate) flow into every provider's
// request. These tests assert the resolver value reaches the wire for
// each client and that per-call evaluation is honored.

func TestApplyOptions_DefaultSystemPromptFn(t *testing.T) {
	o := applyOptions(nil)
	if o.SystemPromptFn == nil {
		t.Fatal("applyOptions must default SystemPromptFn to a non-nil resolver")
	}
	if got := o.SystemPromptFn(); got != SystemPrompt {
		t.Errorf("default resolver returned %q, want the const SystemPrompt", got)
	}
}

func TestOpenAIClient_UsesCustomSystemPrompt(t *testing.T) {
	const custom = "CUSTOM-PROMPT-OPENAI"
	var gotSystem string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var req chatRequest
		_ = json.Unmarshal(body, &req)
		for _, m := range req.Messages {
			if m.Role == "system" {
				gotSystem = m.Content
			}
		}
		json.NewEncoder(w).Encode(map[string]interface{}{
			"choices": []map[string]interface{}{
				{"message": map[string]string{"content": `{"score":1,"reason":"x"}`}},
			},
		})
	}))
	defer server.Close()

	client := NewClient("k", WithEndpoint(server.URL), WithSystemPrompt(func() string { return custom }))
	if _, err := client.AnalyzeSQL("SELECT 1"); err != nil {
		t.Fatal(err)
	}
	if gotSystem != custom {
		t.Errorf("system prompt on wire = %q, want %q", gotSystem, custom)
	}
}

func TestOllamaClient_UsesCustomSystemPrompt(t *testing.T) {
	const custom = "CUSTOM-PROMPT-OLLAMA"
	var gotPrompt string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var req ollamaRequest
		_ = json.Unmarshal(body, &req)
		gotPrompt = req.Prompt
		json.NewEncoder(w).Encode(map[string]string{"response": `{"score":1,"reason":"x"}`})
	}))
	defer server.Close()

	client := NewOllamaClient(WithEndpoint(server.URL), WithSystemPrompt(func() string { return custom }))
	if _, err := client.AnalyzeSQL("SELECT 1"); err != nil {
		t.Fatal(err)
	}
	// Ollama concatenates the system prompt with the SQL; assert the
	// custom prompt is the prefix.
	if len(gotPrompt) < len(custom) || gotPrompt[:len(custom)] != custom {
		t.Errorf("ollama prompt %q must start with custom system prompt %q", gotPrompt, custom)
	}
}

// TestSystemPromptResolver_PerCallReEvaluation proves the resolver is
// consulted on every AnalyzeSQL call (not cached at construction), which
// is what lets a heartbeat license downgrade revert to the default
// prompt at runtime.
func TestSystemPromptResolver_PerCallReEvaluation(t *testing.T) {
	const a, b = "PROMPT-A", "PROMPT-B"
	current := a
	var seen []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var req chatRequest
		_ = json.Unmarshal(body, &req)
		for _, m := range req.Messages {
			if m.Role == "system" {
				seen = append(seen, m.Content)
			}
		}
		json.NewEncoder(w).Encode(map[string]interface{}{
			"choices": []map[string]interface{}{
				{"message": map[string]string{"content": `{"score":1,"reason":"x"}`}},
			},
		})
	}))
	defer server.Close()

	client := NewClient("k", WithEndpoint(server.URL), WithSystemPrompt(func() string { return current }))
	if _, err := client.AnalyzeSQL("SELECT 1"); err != nil {
		t.Fatal(err)
	}
	current = b // simulate a license-state change between calls
	if _, err := client.AnalyzeSQL("SELECT 2"); err != nil {
		t.Fatal(err)
	}
	if len(seen) != 2 || seen[0] != a || seen[1] != b {
		t.Errorf("expected per-call resolution [%q %q], got %v", a, b, seen)
	}
}
