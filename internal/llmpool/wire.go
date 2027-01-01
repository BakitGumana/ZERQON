package llmpool

// Wire helpers shared by the provider dialects: URL normalization (base URLs
// may or may not already carry the API version root), typed HTTP errors, and
// the JSON tool-call envelope for providers that cannot accept native tool
// schemas (NVIDIA NIM's schemas set additionalProperties:false; relays
// without function calling return 400/422).

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"

	"github.com/BakitGumana/zerqon/internal/llm"
)

// apiRoot normalizes a profile base URL: trimmed, no trailing slash.
func apiRoot(base string) string {
	return strings.TrimRight(strings.TrimSpace(base), "/")
}

// versionSuffixes are API version roots some base URLs already carry.
// Longest first so /v1beta/openai matches before /v1beta and /v1.
var versionSuffixes = []string{"/v1beta/openai", "/openai/v1", "/v1beta", "/v1", "/v2"}

// splitVersionRoot splits a normalized base URL into prefix and version
// suffix. ok reports whether the URL already ends in a version root, in
// which case the dialects must append the operation path directly instead
// of inserting another /v1 (the double /v1/v1/... bug).
func splitVersionRoot(root string) (prefix, suffix string, ok bool) {
	for _, s := range versionSuffixes {
		if strings.HasSuffix(root, s) {
			return strings.TrimSuffix(root, s), s, true
		}
	}
	return root, "", false
}

// chatURL is the provider's completion endpoint.
func chatURL(prof Profile) string {
	root := apiRoot(prof.BaseURL)
	_, suffix, ok := splitVersionRoot(root)
	switch prof.Format {
	case FormatAnthropic:
		if ok && suffix == "/v1" {
			return root + "/messages"
		}
		return root + "/v1/messages"
	case FormatOpenAI:
		if ok {
			return root + "/chat/completions"
		}
		return root + "/v1/chat/completions"
	case FormatOpenAIResponse:
		if ok {
			return root + "/responses"
		}
		return root + "/v1/responses"
	default: // FormatOllama and anything unregistered: native /api/chat
		if strings.HasSuffix(root, "/api") {
			return root + "/chat"
		}
		return root + "/api/chat"
	}
}

// modelsURL is the provider's model listing endpoint.
func modelsURL(prof Profile) string {
	root := apiRoot(prof.BaseURL)
	_, suffix, ok := splitVersionRoot(root)
	switch prof.Format {
	case FormatAnthropic:
		if ok && suffix == "/v1" {
			return root + "/models"
		}
		return root + "/v1/models"
	case FormatOpenAI, FormatOpenAIResponse:
		if ok {
			return root + "/models"
		}
		return root + "/v1/models"
	default:
		if strings.HasSuffix(root, "/api") {
			return root + "/tags"
		}
		return root + "/api/tags"
	}
}

// httpError is a non-2xx provider response with its body, so callers can
// distinguish schema rejections (unsupported tools) from outages.
type httpError struct {
	Profile string
	Status  int
	Body    string
}

// Transient implements the llm.IsTransient contract.
func (e *httpError) Transient() bool { return llm.TransientStatus(e.Status) }

func (e *httpError) Error() string {
	return fmt.Sprintf("%s: HTTP %d: %s", e.Profile, e.Status, truncate(e.Body, 300))
}

// isToolsRejection reports whether the provider refused the request because
// of the tool-calling fields. A 4xx whose body mentions tools (or a strict
// schema complaining about extra fields) means native function calling is
// not available on this profile.
func isToolsRejection(err error) bool {
	var he *httpError
	if !errors.As(err, &he) {
		return false
	}
	if he.Status < 400 || he.Status >= 500 {
		return false
	}
	body := strings.ToLower(he.Body)
	for _, marker := range []string{"tool", "extra", "unknown field", "unrecognized", "additional", "not permitted", "unexpected"} {
		if strings.Contains(body, marker) {
			return true
		}
	}
	return false
}

// isProviderStatusError reports whether the failure came with an HTTP
// status (the provider answered). Dial/read/decode failures - the transient
// network class - are worth one same-profile retry; a provider that
// answered with a status gets no retry (the answer is authoritative).
func isProviderStatusError(err error) bool {
	var he *httpError
	return errors.As(err, &he)
}

// isDialFailure reports whether the call never reached the provider: the
// TCP connection itself failed (refused, no route, unresolved host). That
// is the "this endpoint is down" signal - Ollama not running, a firewall -
// and earns the profile a cooldown instead of a dial on every call.
func isDialFailure(err error) bool {
	var opErr *net.OpError
	return errors.As(err, &opErr) && opErr.Op == "dial"
}

// transcriptClip bounds each rendered turn: the envelope re-sends the whole
// transcript as text, so unbounded tool results would blow the context.
const transcriptClip = 6000

const envelopeProtocol = `TOOL CALLING (JSON envelope)
%s
Call exactly one tool per reply. Reply with exactly one JSON object and nothing else:
{"tool":"<name>","args":{...}}
or, when the work is done: {"answer":"your complete final reply"}.`

// envelopeRequest converts a native tool-calling request into the JSON
// envelope form every dialect can speak: tools travel in the system prompt,
// the transcript renders as tagged text.
func envelopeRequest(req *Request) *Request {
	var tools strings.Builder
	for _, t := range req.Tools {
		schema := strings.TrimSpace(string(t.Parameters))
		if schema == "" || schema == "null" {
			schema = `{"type":"object","properties":{}}`
		}
		if len(schema) > 2000 {
			schema = schema[:2000]
		}
		fmt.Fprintf(&tools, "tool %s - %s\n  schema: %s\n", t.Name, t.Description, schema)
	}
	return &Request{
		System:      fmt.Sprintf(envelopeProtocol, tools.String()),
		Prompt:      renderTranscript(req),
		MaxTokens:   req.MaxTokens,
		Temperature: req.Temperature,
	}
}

func renderTranscript(req *Request) string {
	if len(req.Messages) == 0 {
		return req.Prompt
	}
	var b strings.Builder
	for _, m := range req.Messages {
		switch m.Role {
		case "assistant":
			for _, tc := range m.ToolCalls {
				fmt.Fprintf(&b, "[assistant requests tool %s] args: %s\n", tc.Name, clipJSON(tc.Arguments))
			}
			if strings.TrimSpace(m.Content) != "" {
				fmt.Fprintf(&b, "[assistant] %s\n", truncate(m.Content, transcriptClip))
			}
		case "tool":
			ref := ""
			if m.ToolCallID != "" {
				ref = " id=" + m.ToolCallID
			} else if m.ToolName != "" {
				ref = " tool=" + m.ToolName
			}
			fmt.Fprintf(&b, "[tool result%s] %s\n", ref, truncate(m.Content, transcriptClip))
		default:
			fmt.Fprintf(&b, "[%s] %s\n", m.Role, truncate(m.Content, transcriptClip))
		}
	}
	return strings.TrimSpace(b.String())
}

func clipJSON(raw json.RawMessage) string {
	s := strings.TrimSpace(string(raw))
	if s == "" {
		return "{}"
	}
	if len(s) > 2000 {
		return s[:2000]
	}
	return s
}

// envelopeCall is the JSON object the envelope protocol asks for.
type envelopeCall struct {
	Tool   string          `json:"tool"`
	Args   json.RawMessage `json:"args"`
	Answer string          `json:"answer"`
}

// parseEnvelopeReply decodes the model's reply under the JSON protocol.
// ok is false when the reply is neither a tool call nor an answer; the
// caller then keeps the raw text (the model ignored the contract).
func parseEnvelopeReply(text string) ([]ToolCall, string, bool) {
	trimmed := extractJSON(stripFences(text))
	if trimmed == "" {
		return nil, text, false
	}
	var call envelopeCall
	if err := json.Unmarshal([]byte(trimmed), &call); err != nil {
		return nil, text, false
	}
	if call.Tool != "" {
		args := json.RawMessage(strings.TrimSpace(string(call.Args)))
		if len(args) == 0 {
			args = json.RawMessage(`{}`)
		}
		return []ToolCall{{ID: "call_1", Name: call.Tool, Arguments: args}}, "", true
	}
	if strings.TrimSpace(call.Answer) != "" {
		return nil, strings.TrimSpace(call.Answer), true
	}
	return nil, text, false
}

// extractJSON returns the first balanced JSON object in s (strings and
// escapes respected). Providers wrap JSON in prose even when asked not to.
func extractJSON(s string) string {
	start := strings.Index(s, "{")
	if start < 0 {
		return strings.TrimSpace(s)
	}
	depth, inStr, esc := 0, false, false
	for i := start; i < len(s); i++ {
		c := s[i]
		if inStr {
			if esc {
				esc = false
			} else if c == '\\' {
				esc = true
			} else if c == '"' {
				inStr = false
			}
			continue
		}
		switch c {
		case '"':
			inStr = true
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return s[start : i+1]
			}
		}
	}
	return strings.TrimSpace(s[start:])
}
