package llm

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
)

// ollamaClient talks to Ollama's native API (/api/chat, /api/tags).
type ollamaClient struct {
	cfg  Config
	http *http.Client
}

func (c *ollamaClient) Model() string { return c.cfg.Model }

type ollamaMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type ollamaChatRequest struct {
	Model     string          `json:"model"`
	Stream    bool            `json:"stream"`
	Format    string          `json:"format,omitempty"`
	Think     *bool           `json:"think,omitempty"`
	KeepAlive string          `json:"keep_alive,omitempty"`
	Messages  []ollamaMessage `json:"messages"`
	Options   map[string]any  `json:"options,omitempty"`
}

type ollamaChatResponse struct {
	Message struct {
		Role     string `json:"role"`
		Content  string `json:"content"`
		Thinking string `json:"thinking"`
	} `json:"message"`
	Done            bool   `json:"done"`
	PromptEvalCount int    `json:"prompt_eval_count"`
	EvalCount       int    `json:"eval_count"`
	Error           string `json:"error"`
}

type ollamaTagsResponse struct {
	Models []struct {
		Name  string `json:"name"`
		Model string `json:"model"`
	} `json:"models"`
}

// Health probes /api/tags.
func (c *ollamaClient) Health(ctx context.Context) error {
	_, err := getJSON(ctx, c.http, c.cfg.BaseURL+"/api/tags")
	return err
}

// Tags lists installed model tags.
func (c *ollamaClient) Tags(ctx context.Context) ([]string, error) {
	raw, err := getJSON(ctx, c.http, c.cfg.BaseURL+"/api/tags")
	if err != nil {
		return nil, err
	}
	var parsed ollamaTagsResponse
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, fmt.Errorf("llm: decode tags: %w", err)
	}
	names := make([]string, 0, len(parsed.Models))
	for _, m := range parsed.Models {
		name := m.Name
		if name == "" {
			name = m.Model
		}
		if name != "" {
			names = append(names, name)
		}
	}
	return names, nil
}

// Embed batches texts through /api/embed with the embedding model.
func (c *ollamaClient) Embed(ctx context.Context, texts []string) ([][]float32, error) {
	if len(texts) == 0 {
		return nil, nil
	}
	body := struct {
		Model string   `json:"model"`
		Input []string `json:"input"`
	}{Model: c.cfg.EmbedModel, Input: texts}
	raw, err := postJSON(ctx, c.http, c.cfg.BaseURL+"/api/embed", body)
	if err != nil {
		return nil, err
	}
	var parsed struct {
		Embeddings [][]float32 `json:"embeddings"`
		Error      string      `json:"error"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, fmt.Errorf("llm: decode embeddings: %w", err)
	}
	if parsed.Error != "" {
		return nil, fmt.Errorf("llm: server error: %s", parsed.Error)
	}
	if len(parsed.Embeddings) != len(texts) {
		return nil, fmt.Errorf("llm: embed returned %d vectors for %d inputs", len(parsed.Embeddings), len(texts))
	}
	return parsed.Embeddings, nil
}

// ChatJSON asks for one JSON object. Thinking is disabled: the analyst wants
// a schema, not a reasoning trace, and disabling it keeps latency and token
// use predictable on a 6 GB GPU.
func (c *ollamaClient) ChatJSON(ctx context.Context, system, user string, out any) (Usage, error) {
	noThink := false
	body := ollamaChatRequest{
		Model:     c.cfg.Model,
		Stream:    false,
		Format:    "json",
		Think:     &noThink,
		KeepAlive: "30m",
		Messages: []ollamaMessage{
			{Role: "system", Content: system},
			{Role: "user", Content: user},
		},
		Options: map[string]any{
			"temperature": 0.1,
			"num_ctx":     16384,
			"num_predict": c.cfg.MaxTokens,
		},
	}
	raw, err := postJSON(ctx, c.http, c.cfg.BaseURL+"/api/chat", body)
	if err != nil {
		return Usage{}, err
	}
	var parsed ollamaChatResponse
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return Usage{}, fmt.Errorf("llm: decode chat envelope: %w", err)
	}
	if parsed.Error != "" {
		return Usage{}, fmt.Errorf("llm: server error: %s", parsed.Error)
	}
	if err := decodeReply(parsed.Message.Content, out); err != nil {
		return Usage{}, err
	}
	return Usage{PromptTokens: parsed.PromptEvalCount, CompletionTokens: parsed.EvalCount}, nil
}
