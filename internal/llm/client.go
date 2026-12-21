package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// Usage is the token accounting returned by a chat call. Ollama reports
// prompt/eval counts; OpenAI-compatible servers report usage.prompt_tokens
// and usage.completion_tokens.
type Usage struct {
	PromptTokens     int `json:"prompt_tokens"`
	CompletionTokens int `json:"completion_tokens"`
}

// Total returns the summed token count for budget accounting.
func (u Usage) Total() int { return u.PromptTokens + u.CompletionTokens }

// Client is the minimal transport the analyst needs: a health probe, a list
// of installed models, one JSON-only chat call, and batched embeddings for
// the semantic index.
type Client interface {
	// Model returns the configured model tag.
	Model() string
	// Health verifies the endpoint is reachable.
	Health(ctx context.Context) error
	// Tags lists the model names the server has installed.
	Tags(ctx context.Context) ([]string, error)
	// ChatJSON sends one system+user exchange and decodes the reply into out.
	ChatJSON(ctx context.Context, system, user string, out any) (Usage, error)
	// Embed returns one vector per input text.
	Embed(ctx context.Context, texts []string) ([][]float32, error)
}

// APIError is a non-2xx response from the model server.
type APIError struct {
	Status int
	Body   string
}

func (e *APIError) Error() string {
	body := strings.TrimSpace(e.Body)
	if len(body) > 300 {
		body = body[:300] + "…"
	}
	return fmt.Sprintf("llm: server returned %d: %s", e.Status, body)
}

// BadJSONError means the model replied with something that is not the JSON
// object the caller asked for. The caller must treat this as "no analysis".
type BadJSONError struct {
	Content string
	Err     error
}

func (e *BadJSONError) Error() string {
	return fmt.Sprintf("llm: reply was not valid JSON: %v", e.Err)
}

// Unwrap exposes the underlying decode error.
func (e *BadJSONError) Unwrap() error { return e.Err }

// New builds a client for the configured provider. The concrete clients
// implement the full ChatClient (advisory passes + the multi-turn tool
// loop); callers that only need the advisory surface can keep treating the
// result as a Client.
func New(c Config) (ChatClient, error) {
	c.Normalize()
	if err := c.ValidateForUse(); err != nil {
		return nil, err
	}
	hc := &http.Client{Timeout: c.Timeout()}
	switch c.Provider {
	case ProviderOllama:
		return &ollamaClient{cfg: c, http: hc}, nil
	case ProviderOpenAI:
		return &openAIClient{cfg: c, http: hc}, nil
	default:
		return nil, fmt.Errorf("llm: unknown provider %q", c.Provider)
	}
}

// postJSON sends body as JSON and returns the raw response. Non-2xx statuses
// become *APIError.
func postJSON(ctx context.Context, hc *http.Client, url string, body any) ([]byte, error) {
	data, err := json.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("llm: encode request: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("llm: request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("llm: %w", err)
	}
	defer resp.Body.Close() //nolint:errcheck // read-only
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, fmt.Errorf("llm: read response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, &APIError{Status: resp.StatusCode, Body: string(raw)}
	}
	return raw, nil
}

// getJSON fetches a URL and returns the raw body. Non-2xx becomes *APIError.
func getJSON(ctx context.Context, hc *http.Client, url string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("llm: request: %w", err)
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("llm: %w", err)
	}
	defer resp.Body.Close() //nolint:errcheck // read-only
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, fmt.Errorf("llm: read response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, &APIError{Status: resp.StatusCode, Body: string(raw)}
	}
	return raw, nil
}

// decodeReply unmarshals one JSON object into out, wrapping decode failures
// in *BadJSONError so callers can distinguish them from transport errors.
func decodeReply(content string, out any) error {
	if out == nil {
		return nil
	}
	trimmed := strings.TrimSpace(content)
	if trimmed == "" {
		return &BadJSONError{Content: content, Err: fmt.Errorf("empty reply")}
	}
	if err := json.Unmarshal([]byte(trimmed), out); err != nil {
		return &BadJSONError{Content: content, Err: err}
	}
	return nil
}
