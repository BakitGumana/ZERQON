package llm

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
)

// openAIClient talks to any OpenAI-compatible server (llama.cpp, LM Studio,
// vLLM, or a remote gateway when allow_remote is explicitly set).
type openAIClient struct {
	cfg  Config
	http *http.Client
}

func (c *openAIClient) Model() string { return c.cfg.Model }

// apiRoot returns the /v1 root, tolerating a base_url that already ends in /v1.
func (c *openAIClient) apiRoot() string {
	if strings.HasSuffix(c.cfg.BaseURL, "/v1") {
		return c.cfg.BaseURL
	}
	return c.cfg.BaseURL + "/v1"
}

type openAIMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type openAIChatRequest struct {
	Model          string          `json:"model"`
	Messages       []openAIMessage `json:"messages"`
	Temperature    float64         `json:"temperature"`
	MaxTokens      int             `json:"max_tokens"`
	Stream         bool            `json:"stream"`
	ResponseFormat struct {
		Type string `json:"type"`
	} `json:"response_format"`
}

type openAIChatResponse struct {
	Choices []struct {
		Message struct {
			Content string `json:"content"`
		} `json:"message"`
		FinishReason string `json:"finish_reason"`
	} `json:"choices"`
	Usage struct {
		PromptTokens     int `json:"prompt_tokens"`
		CompletionTokens int `json:"completion_tokens"`
	} `json:"usage"`
	Error *struct {
		Message string `json:"message"`
	} `json:"error"`
}

type openAIModelsResponse struct {
	Data []struct {
		ID string `json:"id"`
	} `json:"data"`
}

// Health probes /v1/models.
func (c *openAIClient) Health(ctx context.Context) error {
	_, err := getJSON(ctx, c.http, c.apiRoot()+"/models")
	return err
}

// Tags lists served model ids.
func (c *openAIClient) Tags(ctx context.Context) ([]string, error) {
	raw, err := getJSON(ctx, c.http, c.apiRoot()+"/models")
	if err != nil {
		return nil, err
	}
	var parsed openAIModelsResponse
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, fmt.Errorf("llm: decode models: %w", err)
	}
	names := make([]string, 0, len(parsed.Data))
	for _, m := range parsed.Data {
		if m.ID != "" {
			names = append(names, m.ID)
		}
	}
	return names, nil
}

// Embed batches texts through /v1/embeddings with the embedding model.
func (c *openAIClient) Embed(ctx context.Context, texts []string) ([][]float32, error) {
	if len(texts) == 0 {
		return nil, nil
	}
	body := struct {
		Model string   `json:"model"`
		Input []string `json:"input"`
	}{Model: c.cfg.EmbedModel, Input: texts}
	raw, err := postJSON(ctx, c.http, c.apiRoot()+"/embeddings", body)
	if err != nil {
		return nil, err
	}
	var parsed struct {
		Data []struct {
			Embedding []float32 `json:"embedding"`
			Index     int       `json:"index"`
		} `json:"data"`
		Error *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, fmt.Errorf("llm: decode embeddings: %w", err)
	}
	if parsed.Error != nil && parsed.Error.Message != "" {
		return nil, fmt.Errorf("llm: server error: %s", parsed.Error.Message)
	}
	if len(parsed.Data) != len(texts) {
		return nil, fmt.Errorf("llm: embed returned %d vectors for %d inputs", len(parsed.Data), len(texts))
	}
	out := make([][]float32, len(texts))
	for _, d := range parsed.Data {
		if d.Index >= 0 && d.Index < len(out) {
			out[d.Index] = d.Embedding
		}
	}
	return out, nil
}

// ChatJSON asks for one JSON object via response_format json_object.
func (c *openAIClient) ChatJSON(ctx context.Context, system, user string, out any) (Usage, error) {
	req := openAIChatRequest{
		Model:       c.cfg.Model,
		Temperature: 0.1,
		MaxTokens:   c.cfg.MaxTokens,
		Stream:      false,
		Messages: []openAIMessage{
			{Role: "system", Content: system},
			{Role: "user", Content: user},
		},
	}
	req.ResponseFormat.Type = "json_object"

	data, err := json.Marshal(req)
	if err != nil {
		return Usage{}, fmt.Errorf("llm: encode request: %w", err)
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.apiRoot()+"/chat/completions", strings.NewReader(string(data)))
	if err != nil {
		return Usage{}, fmt.Errorf("llm: request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if key := os.Getenv("ZERQON_LLM_API_KEY"); key != "" {
		httpReq.Header.Set("Authorization", "Bearer "+key)
	}
	resp, err := c.http.Do(httpReq)
	if err != nil {
		return Usage{}, fmt.Errorf("llm: %w", err)
	}
	defer resp.Body.Close() //nolint:errcheck // read-only

	var parsed openAIChatResponse
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		return Usage{}, fmt.Errorf("llm: decode chat envelope: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := resp.Status
		if parsed.Error != nil && parsed.Error.Message != "" {
			msg = parsed.Error.Message
		}
		return Usage{}, &APIError{Status: resp.StatusCode, Body: msg}
	}
	if parsed.Error != nil && parsed.Error.Message != "" {
		return Usage{}, fmt.Errorf("llm: server error: %s", parsed.Error.Message)
	}
	if len(parsed.Choices) == 0 {
		return Usage{}, &BadJSONError{Err: fmt.Errorf("no choices in reply")}
	}
	if err := decodeReply(parsed.Choices[0].Message.Content, out); err != nil {
		return Usage{}, err
	}
	return Usage{PromptTokens: parsed.Usage.PromptTokens, CompletionTokens: parsed.Usage.CompletionTokens}, nil
}
