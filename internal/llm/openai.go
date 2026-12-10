package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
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

// openAIMessage is the plain text turn used by the advisory ChatJSON path.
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

// Wire types for the multi-turn tool loop (Chat). Tool call arguments are a
// JSON-encoded *string* on this dialect.
type openAITool struct {
	Type     string `json:"type"` // always "function"
	Function struct {
		Name        string          `json:"name"`
		Description string          `json:"description,omitempty"`
		Parameters  json.RawMessage `json:"parameters,omitempty"`
	} `json:"function"`
}

type openAIToolCallFunc struct {
	Name      string `json:"name"`
	Arguments string `json:"arguments"` // JSON-encoded object, as a string
}

type openAIToolCall struct {
	ID       string             `json:"id"`
	Type     string             `json:"type"` // always "function"
	Function openAIToolCallFunc `json:"function"`
}

type openAIWireMessage struct {
	Role       string           `json:"role"`
	Content    string           `json:"content,omitempty"`
	ToolCalls  []openAIToolCall `json:"tool_calls,omitempty"`
	ToolCallID string           `json:"tool_call_id,omitempty"`
}

type openAIChatToolRequest struct {
	Model       string              `json:"model"`
	Messages    []openAIWireMessage `json:"messages"`
	Tools       []openAITool        `json:"tools,omitempty"`
	Temperature *float64            `json:"temperature,omitempty"`
	MaxTokens   int                 `json:"max_tokens,omitempty"`
	Stream      bool                `json:"stream"`
}

type openAIChatResponse struct {
	Choices []struct {
		Message struct {
			Content   string           `json:"content"`
			ToolCalls []openAIToolCall `json:"tool_calls"`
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

// postChat posts one chat body to /chat/completions and returns the raw
// envelope bytes. Non-2xx becomes *APIError. Shared by ChatJSON and Chat;
// the Bearer key is attached only when ZERQON_LLM_API_KEY is configured.
func (c *openAIClient) postChat(ctx context.Context, body any) ([]byte, error) {
	data, err := json.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("llm: encode request: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.apiRoot()+"/chat/completions", bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("llm: request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if key := os.Getenv("ZERQON_LLM_API_KEY"); key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("llm: %w", err)
	}
	defer resp.Body.Close() //nolint:errcheck // read-only
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, fmt.Errorf("llm: read response: %w", err)
	}
	status := resp.StatusCode
	var parsed openAIChatResponse
	if err := json.Unmarshal(raw, &parsed); err != nil && status >= 200 && status < 300 {
		return nil, fmt.Errorf("llm: decode chat envelope: %w", err)
	}
	if status < 200 || status >= 300 {
		msg := resp.Status
		if parsed.Error != nil && parsed.Error.Message != "" {
			msg = parsed.Error.Message
		}
		return nil, &APIError{Status: status, Body: msg}
	}
	if parsed.Error != nil && parsed.Error.Message != "" {
		return nil, fmt.Errorf("llm: server error: %s", parsed.Error.Message)
	}
	return raw, nil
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

	raw, err := c.postChat(ctx, req)
	if err != nil {
		return Usage{}, err
	}
	var parsed openAIChatResponse
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return Usage{}, fmt.Errorf("llm: decode chat envelope: %w", err)
	}
	if len(parsed.Choices) == 0 {
		return Usage{}, &BadJSONError{Err: fmt.Errorf("no choices in reply")}
	}
	if err := decodeReply(parsed.Choices[0].Message.Content, out); err != nil {
		return Usage{}, err
	}
	return Usage{PromptTokens: parsed.Usage.PromptTokens, CompletionTokens: parsed.Usage.CompletionTokens}, nil
}

// Chat implements the multi-turn tool-calling transport for OpenAI-compatible
// servers. The transcript is replayed every call; the transport holds no
// state and never executes anything the model asks for.
func (c *openAIClient) Chat(ctx context.Context, req *ChatRequest) (*ChatReply, Usage, error) {
	body := openAIChatToolRequest{
		Model:       c.cfg.Model,
		Temperature: req.Temperature,
		MaxTokens:   req.MaxTokens,
		Stream:      false,
	}
	if body.MaxTokens == 0 {
		body.MaxTokens = c.cfg.MaxTokens
	}
	for _, m := range req.Messages {
		body.Messages = append(body.Messages, c.wireMessage(m))
	}
	for _, t := range req.Tools {
		var wt openAITool
		wt.Type = "function"
		wt.Function.Name = t.Name
		wt.Function.Description = t.Description
		wt.Function.Parameters = t.Schema
		body.Tools = append(body.Tools, wt)
	}

	raw, err := c.postChat(ctx, body)
	if err != nil {
		return nil, Usage{}, err
	}
	var parsed openAIChatResponse
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, Usage{}, fmt.Errorf("llm: decode chat envelope: %w", err)
	}
	if len(parsed.Choices) == 0 {
		return nil, Usage{}, &BadJSONError{Err: fmt.Errorf("no choices in reply")}
	}
	choice := parsed.Choices[0]
	reply := &ChatReply{Content: choice.Message.Content}
	for _, tc := range choice.Message.ToolCalls {
		reply.ToolCalls = append(reply.ToolCalls, ToolCall{
			ID:   tc.ID,
			Name: tc.Function.Name,
			Args: ensureObject(json.RawMessage(tc.Function.Arguments)),
		})
	}
	reply.FinishReason = openAIFinish(choice.FinishReason, len(reply.ToolCalls) > 0)
	usage := Usage{PromptTokens: parsed.Usage.PromptTokens, CompletionTokens: parsed.Usage.CompletionTokens}
	return reply, usage, nil
}

// wireMessage converts one neutral transcript turn to the OpenAI wire shape:
// assistant tool requests carry tool_calls; tool results carry tool_call_id.
func (c *openAIClient) wireMessage(m Message) openAIWireMessage {
	w := openAIWireMessage{Role: m.Role, Content: m.Content, ToolCallID: m.ToolCallID}
	for _, tc := range m.ToolCalls {
		w.ToolCalls = append(w.ToolCalls, openAIToolCall{
			ID:   tc.ID,
			Type: "function",
			Function: openAIToolCallFunc{
				Name:      tc.Name,
				Arguments: string(ensureObject(tc.Args)),
			},
		})
	}
	return w
}

// openAIFinish maps the server's finish_reason to the neutral FinishReason.
// Some servers omit the reason on tool-call turns; the presence of calls
// decides.
func openAIFinish(reason string, hasToolCalls bool) FinishReason {
	switch reason {
	case "tool_calls", "function_call":
		return FinishToolCalls
	case "length", "max_tokens":
		return FinishLength
	default:
		if hasToolCalls {
			return FinishToolCalls
		}
		return FinishStop
	}
}
