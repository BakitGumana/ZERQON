package agent

// The HITL chat agent (gap-closure G4.2): one conversation turn loop over
// the llmpool provider chain, with the P5 toolset behind the single policy
// pipeline (invariant 6 — chat can trigger approvals exactly like a worker).
//
// Protocol: llmpool speaks plain completions, so tool calling rides a JSON
// contract — the model replies with exactly one object, either
//   {"answer": "..."}                        — final text for the operator
//   {"tool": name, "args": {...}, "why": "..."} — one tool call to run
// Anything unparseable is treated as the answer (resilient to model drift).
//
// Invariant 1 applies verbatim: chat never writes the exploration graph. It
// reads findings/graph/traces for grounding and runs tools; the planner
// stays the only intent generator.

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/IloveSinigang666/zerqon/internal/llmpool"
	"github.com/IloveSinigang666/zerqon/internal/policy"
	"github.com/IloveSinigang666/zerqon/internal/tools"
)

// ChatEvent is what the SSE stream relays for one user message.
type ChatEvent struct {
	Type    string `json:"type"` // tool_call|tool_result|approval_pending|answer|error
	Tool    string `json:"tool,omitempty"`
	Summary string `json:"summary,omitempty"`
	Body    string `json:"body,omitempty"`
	// Detail is the model-facing tool output (larger than Body, persisted by
	// the server so the next turn keeps the evidence). Never sent to the UI.
	Detail string `json:"-"`
	// Pending marks a call that is (still) blocked on an operator decision.
	Pending bool `json:"pending,omitempty"`
}

// ChatToolExecutor runs one gated tool call. The production adapter wraps
// the policy pipeline; tests fake it.
type ChatToolExecutor interface {
	Execute(ctx context.Context, call *policy.Call) (*policy.Result, error)
}

// PipelineTools adapts the policy pipeline to the chat loop (the chat
// sibling of orchestrator.PolicyTools). Declines come back as normal tool
// results so the model sees WHY nothing ran.
type PipelineTools struct {
	Pipe *policy.Pipeline
}

// Execute runs the call through the full gate sequence.
func (t *PipelineTools) Execute(ctx context.Context, call *policy.Call) (*policy.Result, error) {
	if t.Pipe == nil {
		return nil, fmt.Errorf("policy: no pipeline wired")
	}
	return t.Pipe.Execute(ctx, &policy.Request{Call: call})
}

// chatMaxTurnsDefault: a verification chain (baseline + payload + control +
// interpretation) needs more room than a plain lookup. ZERQON_CHAT_MAX_TURNS
// overrides, capped at 50.
func chatMaxTurnsDefault() int {
	if v := strings.TrimSpace(os.Getenv("ZERQON_CHAT_MAX_TURNS")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 50 {
			return n
		}
	}
	return 10
}

// ChatAgent runs the loop.
type ChatAgent struct {
	Pool       *llmpool.Pool
	Exec       ChatToolExecutor
	Registry   *tools.Registry // model-facing catalog
	MaxTurns   int             // per user message; default 6
	MaxHistory int             // transcript messages kept verbatim; default 24
	// Grounding is the operator's real data (workspace, recent scans and
	// their findings) injected into every completion. The chat tool call
	// "findings" can read deeper; this block is the baseline awareness that
	// answers "what did you find on <site>" without a lookup round trip.
	Grounding string
}

const (
	chatDefaultMaxHistory = 24
	chatMaxTokens         = 1024
	// chatToolResultChars is how much of one tool result the model sees. The
	// untrusted-data framing alone is ~250 chars, so the old 400-char cap left
	// almost no evidence: a multi-MB openapi dump reached the model as little
	// more than its wrapper line.
	chatToolResultChars = 3000
	// chatToolResultBudget caps the space all tool results may take in one
	// prompt, newest first. 8k ctx (~32k chars) must also hold the system
	// prompt, grounding and the conversation.
	chatToolResultBudget = 9000
	// chatPendingAfter is how long a tool call may run before the stream
	// reports it as possibly waiting on an operator. In-process tools
	// finish faster than this; an ask blocks until decided.
	chatPendingAfter = 750 * time.Millisecond
)

// chatSystemPrompt pins the contract. The graph-write prohibition is a
// code-level invariant; the prompt mirrors it so the model stops asking.
func chatSystemPrompt(toolCatalog string) string {
	return `You are the ZERQON chat agent: the operator's verification partner.
Two jobs: answer questions from what the engine found (findings, graph,
traces), and VERIFY findings hands-on — send probe requests through the http
tool, compare timing/status/content between a baseline and an injected
request, and report confirmed or refuted with the evidence. You NEVER create
goals or intents and never write the exploration graph — the planner is the
only intent generator. Only test targets the operator is authorized to test.

Verification recipe for time-based injection (example: SQLi via SLEEP):
run THREE http requests and compare the [timing] line each result carries:
  1. baseline      - the request without the payload
  2. payload       - the same request with SLEEP(N) injected
  3. control       - SLEEP(0) at the same injection point
Confirmed only if the payload is slower than the baseline by roughly N
seconds AND the control stays fast. For boolean-based injection compare
response content/length/status instead. Report the timings as evidence.
Raw-header attacks (conflicting Content-Length / Transfer-Encoding) are
impossible over this client; those belong to the scan modules.

The prompt may carry a GROUNDING block: the operator's workspace, recent
scans and their real findings. When present, treat it as the source of truth
about what was scanned and found — cite those specifics. When the operator
names "the site" or "the login page", they mean the scans in the grounding
block. For deeper lookups call the findings tool with a scan_id or a query.

Tools you may call (one per turn):
` + toolCatalog + `
To call a tool reply with exactly one JSON object, no prose:
  {"tool":"<name>","args":{...},"why":"one sentence"}
To answer the operator reply with exactly one JSON object, no prose:
  {"answer":"your reply, markdown allowed"}
Answer from evidence. Cite specific findings or traces when you have them.
If the evidence does not cover the question, say so plainly.`
}

// chatTranscript renders the grounding block, the (compacted) history and
// the new user message as the completion prompt. Older rows collapse to one
// honest summary line — the P1 traces-compaction approach, applied to chat.
// Tool results share a newest-first character budget so real evidence
// survives instead of being cut off inside the untrusted-data wrapper.
func chatTranscript(grounding string, history []ChatTurnRecord, userMsg string) string {
	const marker = "…%d earlier messages omitted…"
	var b strings.Builder
	if grounding != "" {
		b.WriteString(grounding)
		b.WriteString("\n\n")
	}
	b.WriteString("Conversation so far:\n")
	if len(history) > chatDefaultMaxHistory {
		fmt.Fprintf(&b, marker+"\n", len(history)-chatDefaultMaxHistory)
		history = history[len(history)-chatDefaultMaxHistory:]
	}
	limits := make([]int, len(history))
	budget := chatToolResultBudget
	for i := len(history) - 1; i >= 0; i-- {
		if history[i].Role != "tool" {
			continue
		}
		n := chatToolResultChars
		if n > budget {
			n = budget
		}
		if n < 0 {
			n = 0
		}
		limits[i] = n
		budget -= n
	}
	for i, t := range history {
		switch t.Role {
		case "user":
			fmt.Fprintf(&b, "operator: %s\n", clip(t.Body, 400))
		case "assistant":
			fmt.Fprintf(&b, "you: %s\n", clip(t.Body, 400))
		case "tool":
			if limits[i] <= 0 {
				b.WriteString("tool result: (older output omitted)\n")
				continue
			}
			fmt.Fprintf(&b, "tool result: %s\n", clip(t.Body, limits[i]))
		}
	}
	fmt.Fprintf(&b, "\noperator: %s\n\nReply with exactly one JSON object now.", clip(userMsg, 400))
	return b.String()
}

type ChatTurnRecord struct {
	Role string
	Body string
}

// clip collapses whitespace and caps visible text. The pre-cut bounds the work
// on multi-MB tool bodies the model would only ever see a slice of.
func clip(s string, max int) string {
	if max <= 0 {
		return ""
	}
	if len(s) > max*8 {
		s = s[:max*8]
	}
	s = strings.Join(strings.Fields(s), " ")
	return cutRunes(s, max)
}

// cutRunes trims to n bytes without splitting a UTF-8 sequence.
func cutRunes(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

func oneLine(s string) string { return clip(s, 400) }

// extractChatReply pulls the first JSON object out of the completion.
func extractChatReply(text string) (json.RawMessage, bool) {
	start := strings.Index(text, "{")
	if start < 0 {
		return nil, false
	}
	depth := 0
	inStr := false
	esc := false
	for i := start; i < len(text); i++ {
		c := text[i]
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
				return json.RawMessage(text[start : i+1]), true
			}
		}
	}
	return nil, false
}

// parseChatReply finds the first JSON object that actually looks like the
// chat contract. Local models sometimes mention paths like {app_id} before
// the envelope, and a first-brace parse would mistake that for the reply.
func parseChatReply(text string) (chatReply, bool) {
	for off := 0; off < len(text); {
		i := strings.IndexByte(text[off:], '{')
		if i < 0 {
			return chatReply{}, false
		}
		start := off + i
		if raw, ok := extractChatReply(text[start:]); ok {
			var r chatReply
			if json.Unmarshal(raw, &r) == nil && (r.Answer != "" || r.Tool != "") {
				return r, true
			}
		}
		off = start + 1
	}
	return chatReply{}, false
}

// unwrapChatAnswer peels accidental JSON wrapping and code fences. Local
// models sometimes answer {"answer":"{\"answer\":\"...\"}"}: the outer
// envelope parses, but the text the operator sees would otherwise be raw
// JSON. One object per level, three levels max, then plain text.
func unwrapChatAnswer(s string) string {
	s = strings.TrimSpace(s)
	for i := 0; i < 3; i++ {
		if strings.HasPrefix(s, "```") {
			if nl := strings.IndexByte(s, '\n'); nl >= 0 {
				s = s[nl+1:]
			}
			s = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(s), "```"))
		}
		if !strings.HasPrefix(s, "{") {
			break
		}
		// extractChatReply tolerates trailing junk (models like to append a
		// closing backtick), unlike a strict unmarshal of the whole string.
		raw, ok := extractChatReply(s)
		if !ok {
			break
		}
		var wrapped chatReply
		if err := json.Unmarshal(raw, &wrapped); err != nil || wrapped.Answer == "" || wrapped.Tool != "" {
			break
		}
		s = strings.TrimSpace(wrapped.Answer)
	}
	return s
}

// chatReply is the model's parsed decision.
type chatReply struct {
	Answer string          `json:"answer"`
	Tool   string          `json:"tool"`
	Args   json.RawMessage `json:"args"`
	Why    string          `json:"why"`
}

// Run processes one user message against the session history. It emits
// stream events and returns the final answer text (the caller persists the
// assistant/tool messages).
func (c *ChatAgent) Run(ctx context.Context, history []ChatTurnRecord, userMsg string, emit func(ChatEvent)) (string, error) {
	if c.Pool == nil {
		return "", fmt.Errorf("chat: no provider pool wired")
	}
	maxTurns := c.MaxTurns
	if maxTurns <= 0 {
		maxTurns = chatMaxTurnsDefault()
	}
	maxHistory := c.MaxHistory
	if maxHistory <= 0 {
		maxHistory = chatDefaultMaxHistory
	}

	catalog := ""
	if c.Registry != nil {
		catalog = string(c.Registry.Describe())
	}
	system := chatSystemPrompt(catalog)

	// local history copy grows with tool turns inside this Run
	conv := append([]ChatTurnRecord(nil), history...)
	var lastCall string // the last executed tool call, for repeat detection

	for turn := 0; turn < maxTurns; turn++ {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		if len(conv) > maxHistory+maxTurns+4 {
			conv = conv[len(conv)-maxHistory-maxTurns-4:]
		}
		resp, err := c.Pool.Complete(ctx, &llmpool.Request{
			System:    system,
			Prompt:    chatTranscript(c.Grounding, conv, userMsg),
			MaxTokens: chatMaxTokens,
		})
		if err != nil {
			return "", err
		}

		reply, _ := parseChatReply(resp.Text)
		if reply.Tool == "" {
			ans := strings.TrimSpace(reply.Answer)
			if ans == "" {
				ans = strings.TrimSpace(resp.Text) // model drift: the raw text IS the answer
			}
			ans = unwrapChatAnswer(ans)
			if ans == "" {
				// An empty visible reply (reasoning-only or budget exhausted)
				// must become a visible error: a blank bubble that ends the
				// run is the worst outcome for the operator.
				return "", fmt.Errorf("chat: the model returned an empty reply (it may have spent its tokens on hidden reasoning or hit the context limit)")
			}
			emit(ChatEvent{Type: "answer", Body: ans})
			return ans, nil
		}

		// tool turn: emit, run through the gate, report. An identical
		// repeat of the previous call is not executed again — the model
		// gets its previous result back with a nudge to change approach.
		call := &policy.Call{Tool: reply.Tool, Args: reply.Args}
		if err := c.fillCall(call, reply.Args); err != nil {
			body := "tool error: " + err.Error()
			emit(ChatEvent{Type: "tool_result", Tool: reply.Tool, Body: body, Summary: "error"})
			conv = append(conv, ChatTurnRecord{Role: "tool", Body: body})
			continue
		}
		identity := fmt.Sprintf("%s %s", call.Tool, call.Render())
		if lastCall != "" && identity == lastCall {
			nudge := "skipped: you already ran this exact call and received that result; it will not change. Change the approach or answer with what you have."
			emit(ChatEvent{Type: "tool_result", Tool: call.Tool, Body: nudge, Summary: "skipped (repeated call)"})
			conv = append(conv, ChatTurnRecord{Role: "tool", Body: nudge})
			continue
		}
		emit(ChatEvent{Type: "tool_call", Tool: call.Tool, Summary: call.Render()})

		res, execErr := c.execWithPending(ctx, call, emit)
		if execErr != nil {
			if ctx.Err() != nil {
				return "", ctx.Err()
			}
			// the tool itself failed (bad args, transport, ...): the model
			// sees the error and adapts — a tool failure is not a chat failure
			body := "tool error: " + execErr.Error()
			emit(ChatEvent{Type: "tool_result", Tool: call.Tool, Body: body, Summary: "error"})
			conv = append(conv,
				ChatTurnRecord{Role: "assistant", Body: fmt.Sprintf("tool call %s: %s", call.Tool, oneLine(call.Render()))},
				ChatTurnRecord{Role: "tool", Body: body})
			continue
		}
		body := res.Framed
		if res.DeclinedBy != "" {
			body = "declined by " + res.DeclinedBy + ": " + res.Reason
		}
		detail := clip(body, chatToolResultChars)
		emit(ChatEvent{Type: "tool_result", Tool: call.Tool, Body: oneLine(body), Detail: detail, Summary: fmt.Sprintf("exit=%d bytes=%d", res.ExitCode, len(res.Output))})
		lastCall = identity
		conv = append(conv,
			ChatTurnRecord{Role: "assistant", Body: fmt.Sprintf("tool call %s: %s", call.Tool, oneLine(call.Render()))},
			ChatTurnRecord{Role: "tool", Body: detail})
	}
	emit(ChatEvent{Type: "error", Body: fmt.Sprintf("gave up after %d turns without an answer", maxTurns)})
	return "", fmt.Errorf("chat: no answer after %d turns", maxTurns)
}

// fillCall maps the model's args onto the pipeline Call shape (URL/command),
// mirroring orchestrator.toolArgs.
func (c *ChatAgent) fillCall(call *policy.Call, args json.RawMessage) error {
	if len(args) == 0 {
		return nil
	}
	var a struct {
		Command []string `json:"command"`
		URL     string   `json:"url"`
		Method  string   `json:"method"`
	}
	if err := json.Unmarshal(args, &a); err != nil {
		return fmt.Errorf("unparseable args: %w", err)
	}
	call.URL = a.URL
	call.Command = a.Command
	if c.Registry != nil {
		if entry, ok := c.Registry.Get(call.Tool); ok && entry.InProcess {
			call.InProcess = true
		}
	}
	return nil
}

// execWithPending runs the gated call; if it is still running after
// chatPendingAfter it reports approval_pending once and keeps waiting. An
// ask blocks inside ConsoleApprovals until the operator decides — the
// console's approvals queue is the card.
func (c *ChatAgent) execWithPending(ctx context.Context, call *policy.Call, emit func(ChatEvent)) (*policy.Result, error) {
	type outcome struct {
		res *policy.Result
		err error
	}
	done := make(chan outcome, 1)
	go func() {
		res, err := c.Exec.Execute(ctx, call)
		done <- outcome{res, err}
	}()
	timer := time.NewTimer(chatPendingAfter)
	defer timer.Stop()
	pending := false
	for {
		select {
		case out := <-done:
			if out.err != nil && ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return out.res, out.err
		case <-timer.C:
			if !pending {
				pending = true
				emit(ChatEvent{Type: "tool_call", Tool: call.Tool, Pending: true, Summary: "waiting for an operator decision (see Approvals, pending)"})
			}
			timer.Reset(chatPendingAfter)
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}
