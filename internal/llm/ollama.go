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

// ollamaMessage is the plain text turn used by the advisory ChatJSON path.
type ollamaMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

// Wire types for the multi-turn tool loop (Chat). Unlike OpenAI, Ollama's
// tool_call arguments arrive and depart as a JSON *object*, and assistant
// turns carry tool_calls inline.
type ollamaToolCallFunc struct {
	Name      string         `json:"name"`
	Arguments map[string]any `json:"arguments,omitempty"`
}

type ollamaToolCall struct {
	Function ollamaToolCallFunc `json:"function"`
}

type ollamaWireMessage struct {
	Role      string           `json:"role"`
	Content   string           `json:"content,omitempty"`
	ToolCalls []ollamaToolCall `json:"tool_calls,omitempty"`
}

type ollamaTool struct {
	Type     string `json:"type"` // always "function"
	Function struct {
		Name        string          `json:"name"`
		Description string          `json:"description,omitempty"`
		Parameters  json.RawMessage `json:"parameters,omitempty"`
	} `json:"function"`
}

type ollamaChatRequest struct {
	Model     string              `json:"model"`
	Stream    bool                `json:"stream"`
	Format    string              `json:"format,omitempty"`
	Think     *bool               `json:"think,omitempty"`
	KeepAlive string              `json:"keep_alive,omitempty"`
	Messages  []ollamaWireMessage `json:"messages"`
	Tools     []ollamaTool        `json:"tools,omitempty"`
	Options   map[string]any      `json:"options,omitempty"`
}

type ollamaChatResponse struct {
	Message struct {
		Role      string           `json:"role"`
		Content   string           `json:"content"`
		Thinking  string           `json:"thinking"`
		ToolCalls []ollamaToolCall `json:"tool_calls"`
	} `json:"message"`
	Done            bool   `json:"done"`
	DoneReason      string `json:"done_reason"`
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
		Messages: []ollamaWireMessage{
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

// Chat implements the multi-turn tool-calling transport for Ollama's native
// API. Thinking stays disabled: the exploiter's reasoning lives in its
// scratchpad tools, and a disabled think keeps token use and latency
// predictable on a local GPU (same trade as ChatJSON).
func (c *ollamaClient) Chat(ctx context.Context, req *ChatRequest) (*ChatReply, Usage, error) {
	noThink := false
	body := ollamaChatRequest{
		Model:     c.cfg.Model,
		Stream:    false,
		Think:     &noThink,
		KeepAlive: "30m",
		Options: map[string]any{
			"temperature": tempOr(req.Temperature),
			"num_ctx":     16384,
		},
	}
	if n := req.MaxTokens; n > 0 {
		body.Options["num_predict"] = n
	} else {
		body.Options["num_predict"] = c.cfg.MaxTokens
	}
	for _, m := range req.Messages {
		body.Messages = append(body.Messages, ollamaWire(m))
	}
	for _, t := range req.Tools {
		var wt ollamaTool
		wt.Type = "function"
		wt.Function.Name = t.Name
		wt.Function.Description = t.Description
		wt.Function.Parameters = t.Schema
		body.Tools = append(body.Tools, wt)
	}

	raw, err := postJSON(ctx, c.http, c.cfg.BaseURL+"/api/chat", body)
	if err != nil {
		return nil, Usage{}, err
	}
	var parsed ollamaChatResponse
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, Usage{}, fmt.Errorf("llm: decode chat envelope: %w", err)
	}
	if parsed.Error != "" {
		return nil, Usage{}, fmt.Errorf("llm: server error: %s", parsed.Error)
	}

	reply := &ChatReply{Content: parsed.Message.Content}
	for _, tc := range parsed.Message.ToolCalls {
		reply.ToolCalls = append(reply.ToolCalls, ToolCall{
			Name: tc.Function.Name,
			Args: ollamaArgsRaw(tc.Function.Arguments),
		})
	}
	reply.FinishReason = ollamaFinish(parsed.DoneReason, len(reply.ToolCalls) > 0)
	usage := Usage{PromptTokens: parsed.PromptEvalCount, CompletionTokens: parsed.EvalCount}
	return reply, usage, nil
}

// ollamaWire converts one neutral transcript turn to Ollama's native shape:
// assistant tool requests embed tool_calls (arguments as an object); tool
// results are plain "tool" role turns with the answer as content.
func ollamaWire(m Message) ollamaWireMessage {
	w := ollamaWireMessage{Role: m.Role, Content: m.Content}
	for _, tc := range m.ToolCalls {
		call := ollamaToolCall{Function: ollamaToolCallFunc{Name: tc.Name}}
		if len(ensureObject(tc.Args)) > 0 {
			var obj map[string]any
			if err := json.Unmarshal(ensureObject(tc.Args), &obj); err == nil && obj != nil {
				call.Function.Arguments = obj
			}
		}
		w.ToolCalls = append(w.ToolCalls, call)
	}
	return w
}

// ollamaArgsRaw converts Ollama's object-shaped arguments back to raw JSON.
// A nil map becomes an empty object, never a bare "null".
func ollamaArgsRaw(args map[string]any) json.RawMessage {
	if args == nil {
		return json.RawMessage(`{}`)
	}
	raw, err := json.Marshal(args)
	if err != nil {
		return json.RawMessage(`{}`)
	}
	return raw
}

// ollamaFinish maps done_reason to the neutral FinishReason. Older Ollama
// builds omit done_reason entirely; tool calls decide in that case.
func ollamaFinish(reason string, hasToolCalls bool) FinishReason {
	switch reason {
	case "length":
		return FinishLength
	case "stop", "":
		if hasToolCalls {
			return FinishToolCalls
		}
		return FinishStop
	default:
		if hasToolCalls {
			return FinishToolCalls
		}
		return FinishStop
	}
}
