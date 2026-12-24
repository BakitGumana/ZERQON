package llm

import (
	"context"
	"encoding/json"
)

// Multi-turn tool-calling transport (exploiter tier, roadmap phase 2).
//
// ChatClient extends the advisory Client with one capability: a multi-turn
// chat loop where the model may declare and call tools. The transport is
// still deliberately dumb - it moves turns and tool calls; it never runs
// anything, never decides, and never talks to a scan target. The caller
// (the exploiter's dispatcher) owns tool execution through the policy
// pipeline, exactly as the GET-only agent owns its probes.
//
// Both shipped providers (ollama native, OpenAI-compatible) implement it.
// Existing llm.Client fakes in other packages are unaffected: Chat lives on
// the narrower ChatClient interface.

// Roles for Message.
const (
	RoleSystem    = "system"
	RoleUser      = "user"
	RoleAssistant = "assistant"
	RoleTool      = "tool"
)

// Tool declares one callable function the model may invoke.
type Tool struct {
	Name        string
	Description string
	// Schema is the JSON Schema of the parameters object. Nil means no
	// parameters.
	Schema json.RawMessage
}

// ToolCall is one function invocation the model requested. Args is the raw
// JSON object the model produced - possibly malformed (truncated output,
// hallucinated syntax); the dispatcher owns validation and counts bad calls
// the same way the GET agent counts invalid probes.
type ToolCall struct {
	ID   string
	Name string
	Args json.RawMessage
}

// Message is one turn of a chat transcript.
type Message struct {
	Role    string
	Content string
	// ToolCalls is set on assistant turns that request tool execution.
	ToolCalls []ToolCall
	// ToolCallID is set on tool turns: the call this result answers.
	ToolCallID string
}

// FinishReason says why the model stopped.
type FinishReason string

const (
	FinishStop      FinishReason = "stop"       // natural end of turn
	FinishToolCalls FinishReason = "tool_calls" // model wants tools run
	FinishLength    FinishReason = "length"     // token budget exhausted
)

// ChatRequest is one round trip. Messages is the full transcript - the
// transport keeps no server-side state, so the caller replays history every
// call (the exploiter keeps its transcript in the run store).
type ChatRequest struct {
	Messages []Message
	Tools    []Tool
	// Temperature: nil = package default (0.1). Explicit values win.
	Temperature *float64
	// MaxTokens: 0 = configured default. Tool loops usually want more than
	// the advisory default of 512.
	MaxTokens int
}

// ChatReply is the model's next turn.
type ChatReply struct {
	Content      string
	ToolCalls    []ToolCall
	FinishReason FinishReason
}

// ChatClient is the advisory Client plus the multi-turn tool-calling loop.
type ChatClient interface {
	Client
	// Chat sends one round trip and returns the model's next turn.
	Chat(ctx context.Context, req *ChatRequest) (*ChatReply, Usage, error)
}

// defaultTemperature is the package-wide sampling temperature (advisory and
// agent passes both run cold; exploitation wants predictable, not creative).
const defaultTemperature = 0.1

// tempOr returns the request temperature or the package default.
func tempOr(t *float64) float64 {
	if t == nil {
		return defaultTemperature
	}
	return *t
}

// ensureObject normalizes model-produced tool arguments to a JSON object:
// empty becomes "{}", anything that fails to parse is kept as-is (the
// dispatcher will reject it and count the invalid call).
func ensureObject(args json.RawMessage) json.RawMessage {
	trimmed := trimSpaceJSON(args)
	if len(trimmed) == 0 {
		return json.RawMessage(`{}`)
	}
	return trimmed
}

func trimSpaceJSON(raw json.RawMessage) json.RawMessage {
	i, j := 0, len(raw)
	for i < j && isSpaceJSON(raw[i]) {
		i++
	}
	for j > i && isSpaceJSON(raw[j-1]) {
		j--
	}
	return raw[i:j]
}

func isSpaceJSON(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r'
}
