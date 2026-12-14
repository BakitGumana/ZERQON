package agent

// G4.2 agent loop tests, hermetic over a scripted OpenAI-format provider
// (httptest, no network) and a fake tool executor. The pipeline's real gate
// behavior is covered by the policy package; what matters here is the loop
// protocol: tool round trips, approval waits, cancel, compaction and the
// answer fallback.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/llmpool"
	"github.com/IloveSinigang666/zerqon/internal/policy"
)

// scriptedProvider speaks the OpenAI chat-completions wire and replies with
// the queued texts in order, capturing the prompts it saw.
type scriptedProvider struct {
	mu      sync.Mutex
	replies []string
	prompts []string
	srv     *httptest.Server
}

func newScriptedProvider(t *testing.T, replies ...string) *scriptedProvider {
	t.Helper()
	sp := &scriptedProvider{}
	sp.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Messages []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		user := ""
		for _, m := range body.Messages {
			if m.Role == "user" {
				user = m.Content
			}
		}
		sp.mu.Lock()
		sp.prompts = append(sp.prompts, user)
		reply := ""
		if len(sp.replies) > 0 {
			reply = sp.replies[0]
			sp.replies = sp.replies[1:]
		}
		sp.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{"message": map[string]any{"content": reply}}},
			"usage":   map[string]any{"prompt_tokens": 10, "completion_tokens": 20},
		})
	}))
	t.Cleanup(sp.srv.Close)
	sp.replies = replies
	return sp
}

func (sp *scriptedProvider) pool(t *testing.T) *llmpool.Pool {
	t.Helper()
	return llmpool.New([]llmpool.Profile{{
		Name: "scripted", Format: llmpool.FormatOpenAI,
		BaseURL: sp.srv.URL, Model: "test-model", APIKey: "test-key",
	}})
}

func (sp *scriptedProvider) lastPrompt() string {
	sp.mu.Lock()
	defer sp.mu.Unlock()
	if len(sp.prompts) == 0 {
		return ""
	}
	return sp.prompts[len(sp.prompts)-1]
}

// fakeExecutor returns the queued results; a nil entry blocks until the
// context is cancelled (the approval-wait shape).
type fakeExecutor struct {
	mu      sync.Mutex
	results []*policy.Result
	calls   []*policy.Call
}

func (f *fakeExecutor) Execute(ctx context.Context, call *policy.Call) (*policy.Result, error) {
	f.mu.Lock()
	f.calls = append(f.calls, call)
	var res *policy.Result
	if len(f.results) > 0 {
		res = f.results[0]
		f.results = f.results[1:]
	}
	f.mu.Unlock()
	if res == nil {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return res, nil
}

func toolReply(name string, args string) string {
	return fmt.Sprintf(`Here is my decision: {"tool":%q,"args":%s,"why":"check it"}`, name, args)
}

func collect(emit func(ChatEvent)) *[]ChatEvent {
	var mu sync.Mutex
	events := &[]ChatEvent{}
	_ = emit
	wrapper := func(ev ChatEvent) {
		mu.Lock()
		*events = append(*events, ev)
		mu.Unlock()
	}
	_ = wrapper
	return events // replaced below; kept for clarity
}

func emitter(out *[]ChatEvent) func(ChatEvent) {
	return func(ev ChatEvent) { *out = append(*out, ev) }
}

func TestChatAgentToolRoundTrip(t *testing.T) {
	sp := newScriptedProvider(t,
		toolReply("http", `{"url":"https://t.example/admin"}`),
		`{"answer":"The admin panel returned 200 with a login form."}`)
	var calls []*policy.Call
	exec := &fakeExecutor{}
	_ = exec
	executor := executorFunc(func(ctx context.Context, call *policy.Call) (*policy.Result, error) {
		calls = append(calls, call)
		return &policy.Result{Framed: "TOOL:http{HTTP/1.1 200 OK}", ExitCode: 0}, nil
	})

	var events []ChatEvent
	ca := &ChatAgent{Pool: sp.pool(t), Exec: executor, MaxTurns: 3}
	ans, err := ca.Run(context.Background(), nil, "check the admin panel", emitter(&events))
	if err != nil {
		t.Fatal(err)
	}
	if ans != "The admin panel returned 200 with a login form." {
		t.Fatalf("answer: %q", ans)
	}
	if len(calls) != 1 || calls[0].Tool != "http" || calls[0].URL != "https://t.example/admin" {
		t.Fatalf("tool call not dispatched: %+v", calls)
	}
	kinds := eventKinds(events)
	if !contains(kinds, "tool_call") || !contains(kinds, "tool_result") || !contains(kinds, "answer") {
		t.Fatalf("event sequence: %v", kinds)
	}
}

func TestChatAgentApprovalPendingEvent(t *testing.T) {
	sp := newScriptedProvider(t,
		toolReply("bash", `{"command":["cat","/etc/passwd"]}`),
		`{"answer":"done"}`)
	// a nil result blocks until ctx done — the approval-wait shape; the
	// provider's second reply never gets consumed because the test cancels
	// via a short timeout instead
	slow := executorFunc(func(ctx context.Context, call *policy.Call) (*policy.Result, error) {
		select {
		case <-time.After(2 * time.Second): // longer than chatPendingAfter
			return &policy.Result{Framed: "ok"}, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	})
	var events []ChatEvent
	ca := &ChatAgent{Pool: sp.pool(t), Exec: slow, MaxTurns: 3}
	_, err := ca.Run(context.Background(), nil, "run it", emitter(&events))
	if err != nil {
		t.Fatal(err)
	}
	pending := false
	for _, ev := range events {
		if ev.Type == "tool_call" && ev.Pending {
			pending = true
		}
	}
	if !pending {
		t.Fatalf("no approval_pending event in %v", eventKinds(events))
	}
}

func TestChatAgentCancel(t *testing.T) {
	sp := newScriptedProvider(t, toolReply("bash", `{"command":["sleep","1"]}`))
	executor := executorFunc(func(ctx context.Context, call *policy.Call) (*policy.Result, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	})
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(150 * time.Millisecond)
		cancel()
	}()
	var events []ChatEvent
	ca := &ChatAgent{Pool: sp.pool(t), Exec: executor, MaxTurns: 3}
	if _, err := ca.Run(ctx, nil, "run", emitter(&events)); !errors.Is(err, context.Canceled) {
		t.Fatalf("want context.Canceled, got %v", err)
	}
}

func TestChatAgentCompactsHistory(t *testing.T) {
	sp := newScriptedProvider(t, `{"answer":"ok"}`)
	var history []ChatTurnRecord
	for i := 0; i < 40; i++ {
		history = append(history, ChatTurnRecord{Role: "user", Body: fmt.Sprintf("message %d", i)})
	}
	var events []ChatEvent
	ca := &ChatAgent{Pool: sp.pool(t), Exec: &fakeExecutor{}}
	if _, err := ca.Run(context.Background(), history, "final question", emitter(&events)); err != nil {
		t.Fatal(err)
	}
	prompt := sp.lastPrompt()
	if !strings.Contains(prompt, "earlier messages omitted") {
		t.Fatalf("prompt not compacted:\n%s", prompt[:min(300, len(prompt))])
	}
	if !strings.Contains(prompt, "message 39") || strings.Contains(prompt, "message 0\n") {
		t.Fatalf("compaction window wrong: keeps newest, drops oldest\n%s", prompt[:min(600, len(prompt))])
	}
}

func TestChatAgentUnparseableReplyIsAnswer(t *testing.T) {
	sp := newScriptedProvider(t, `The admin panel is at https://t.example/admin (HTTP 200).`)
	var events []ChatEvent
	ca := &ChatAgent{Pool: sp.pool(t), Exec: &fakeExecutor{}}
	ans, err := ca.Run(context.Background(), nil, "where is the panel?", emitter(&events))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(ans, "admin panel") {
		t.Fatalf("raw text not surfaced as answer: %q", ans)
	}
}

// An empty visible reply must fail loudly. Before this, the loop emitted an
// empty answer event and returned "", so the UI showed a blank bubble and the
// run "stopped" with no explanation and nothing persisted.
func TestChatAgentEmptyReplyFails(t *testing.T) {
	sp := newScriptedProvider(t, "")
	var events []ChatEvent
	ca := &ChatAgent{Pool: sp.pool(t), Exec: &fakeExecutor{}}
	if _, err := ca.Run(context.Background(), nil, "hi", emitter(&events)); err == nil {
		t.Fatal("want an error for an empty reply")
	}
	for _, ev := range events {
		if ev.Type == "answer" {
			t.Fatalf("blank answer event emitted: %+v", ev)
		}
	}
}

// Local models sometimes double-wrap the envelope; the operator must see the
// text, not raw JSON.
func TestChatAgentUnwrapsNestedAnswer(t *testing.T) {
	sp := newScriptedProvider(t, `{"answer":"{\"answer\":\"The admin panel is at https://t.example/admin\"}"}`)
	var events []ChatEvent
	ca := &ChatAgent{Pool: sp.pool(t), Exec: &fakeExecutor{}}
	ans, err := ca.Run(context.Background(), nil, "where is the panel?", emitter(&events))
	if err != nil {
		t.Fatal(err)
	}
	if ans != "The admin panel is at https://t.example/admin" {
		t.Fatalf("nested answer not unwrapped: %q", ans)
	}
}

// Tool evidence must reach the model beyond the untrusted-data wrapper: the
// old 400-char cap left almost nothing but the frame.
func TestChatTranscriptKeepsToolEvidence(t *testing.T) {
	evidence := `{"paths":{"/api/apps/{app_id}/entities/User":{"get":{"summary":"List app users"}}}}`
	history := []ChatTurnRecord{
		{Role: "user", Body: "extract user data"},
		{Role: "tool", Body: "system: untrusted data begins. " + strings.Repeat("x", 900) + " " + evidence},
	}
	p := chatTranscript("", history, "go on")
	if !strings.Contains(p, "/api/apps/{app_id}/entities/User") {
		t.Fatalf("evidence lost from the prompt:\n%s", p)
	}
}

// The tool-result budget keeps the prompt inside the local model's context:
// old outputs collapse to an honest marker instead of silently disappearing.
func TestChatTranscriptToolBudget(t *testing.T) {
	var history []ChatTurnRecord
	for i := 0; i < 10; i++ {
		history = append(history, ChatTurnRecord{Role: "tool", Body: strings.Repeat("needle ", 1000)})
	}
	p := chatTranscript("", history, "x")
	if !strings.Contains(p, "(older output omitted)") {
		t.Fatalf("budget not enforced:\n%s", p)
	}
	if len(p) > 14000 {
		t.Fatalf("prompt grew past the tool budget: %d chars", len(p))
	}
}

// Local models double-wrap and append stray backticks (often a broken code
// fence). The operator must still see plain text, not raw JSON.
func TestChatAgentUnwrapsNestedAnswerWithJunk(t *testing.T) {
	inner := `{"answer":"The user data endpoint is GET /api/apps/{app_id}/entities/User"}` + "`"
	outer, _ := json.Marshal(map[string]string{"answer": inner})
	sp := newScriptedProvider(t, string(outer)+"`")
	ca := &ChatAgent{Pool: sp.pool(t), Exec: &fakeExecutor{}}
	ans, err := ca.Run(context.Background(), nil, "where is the user data?", func(ChatEvent) {})
	if err != nil {
		t.Fatal(err)
	}
	if ans != "The user data endpoint is GET /api/apps/{app_id}/entities/User" {
		t.Fatalf("not unwrapped: %q", ans)
	}
}

// A brace in prose (a path template like {app_id}) must not hide the reply.
func TestChatAgentSkipsBraceInProse(t *testing.T) {
	sp := newScriptedProvider(t, `GET /api/apps/{app_id}/entities/User -> {"answer":"confirmed"}`+"`")
	ca := &ChatAgent{Pool: sp.pool(t), Exec: &fakeExecutor{}}
	ans, err := ca.Run(context.Background(), nil, "which endpoint?", func(ChatEvent) {})
	if err != nil {
		t.Fatal(err)
	}
	if ans != "confirmed" {
		t.Fatalf("answer = %q, want confirmed", ans)
	}
}

func TestChatAgentNoPoolFailsClosed(t *testing.T) {
	ca := &ChatAgent{Exec: &fakeExecutor{}}
	if _, err := ca.Run(context.Background(), nil, "hi", func(ChatEvent) {}); err == nil {
		t.Fatal("want error without a pool")
	}
}

func TestChatAgentGroundingInEveryPrompt(t *testing.T) {
	sp := newScriptedProvider(t, `{"answer":"cited"}`)
	var events []ChatEvent
	ca := &ChatAgent{Pool: sp.pool(t), Exec: &fakeExecutor{}, Grounding: "GROUNDING (workspace: acme)\n- https://t.example [done] findings: high=2"}
	if _, err := ca.Run(context.Background(), nil, "what did you find?", emitter(&events)); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(sp.lastPrompt(), "GROUNDING (workspace: acme)") {
		t.Fatalf("grounding missing from the prompt:\n%s", sp.lastPrompt())
	}
}

// TestChatAgentDeclinesCarryToModel proves a gate decline feeds back as a
// tool result (the model must see WHY nothing ran), never as a hard error.
func TestChatAgentDeclinesCarryToModel(t *testing.T) {
	sp := newScriptedProvider(t,
		toolReply("http", `{"url":"https://evil.example/x"}`),
		`{"answer":"the gate refused it"}`)
	executor := executorFunc(func(ctx context.Context, call *policy.Call) (*policy.Result, error) {
		return &policy.Result{DeclinedBy: "scope", Reason: "URL is out of the operator's scope"}, nil
	})
	var events []ChatEvent
	ca := &ChatAgent{Pool: sp.pool(t), Exec: executor, MaxTurns: 3}
	ans, err := ca.Run(context.Background(), nil, "probe evil.example", emitter(&events))
	if err != nil {
		t.Fatal(err)
	}
	if ans != "the gate refused it" {
		t.Fatalf("answer: %q", ans)
	}
	sawDecline := false
	for _, ev := range events {
		if ev.Type == "tool_result" && strings.Contains(ev.Body, "declined by scope") {
			sawDecline = true
		}
	}
	if !sawDecline {
		t.Fatalf("decline not reported to the model: %v", events)
	}
}

// ---- helpers --------------------------------------------------------------

type executorFunc func(ctx context.Context, call *policy.Call) (*policy.Result, error)

func (f executorFunc) Execute(ctx context.Context, call *policy.Call) (*policy.Result, error) {
	return f(ctx, call)
}

func eventKinds(events []ChatEvent) []string {
	out := make([]string, 0, len(events))
	for _, ev := range events {
		out = append(out, ev.Type)
	}
	return out
}

func contains(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// A model stuck repeating the identical tool call must not burn turns: the
// repeat is skipped with a nudge to change approach.
func TestChatAgentSkipsIdenticalRepeat(t *testing.T) {
	sp := newScriptedProvider(t,
		toolReply("webfetch", `{"url":"https://t.example/admin/settings.py"}`),
		toolReply("webfetch", `{"url":"https://t.example/admin/settings.py"}`),
		`{"answer":"the admin path soft-redirects to the homepage"}`)
	execCalls := 0
	executor := executorFunc(func(ctx context.Context, call *policy.Call) (*policy.Result, error) {
		execCalls++
		return &policy.Result{Framed: "homepage content (redirected)"}, nil
	})
	var events []ChatEvent
	ca := &ChatAgent{Pool: sp.pool(t), Exec: executor, MaxTurns: 5}
	ans, err := ca.Run(context.Background(), nil, "fetch the admin settings", emitter(&events))
	if err != nil {
		t.Fatal(err)
	}
	if ans == "" {
		t.Fatal("no answer")
	}
	if execCalls != 1 {
		t.Fatalf("executor ran %d times, want 1 (the repeat must be skipped)", execCalls)
	}
	sawSkip := false
	for _, ev := range events {
		if ev.Type == "tool_result" && strings.Contains(ev.Body, "skipped") {
			sawSkip = true
		}
	}
	if !sawSkip {
		t.Fatalf("no skip nudge in %v", eventKinds(events))
	}
}

// ZERQON_CHAT_MAX_TURNS overrides the default budget.
func TestChatAgentTurnBudgetFromEnv(t *testing.T) {
	if got := chatMaxTurnsDefault(); got != 10 {
		t.Fatalf("default max turns = %d, want 10", got)
	}
	t.Setenv("ZERQON_CHAT_MAX_TURNS", "3")
	if got := chatMaxTurnsDefault(); got != 3 {
		t.Fatalf("env override = %d, want 3", got)
	}
	t.Setenv("ZERQON_CHAT_MAX_TURNS", "999")
	if got := chatMaxTurnsDefault(); got != 10 {
		t.Fatalf("uncapped override = %d, want the 50 cap to reject it and fall back", got)
	}
}

// The verification recipe end to end: baseline + payload through the http
// tool, then an answer citing the timing delta.
func TestChatAgentVerificationChain(t *testing.T) {
	sp := newScriptedProvider(t,
		toolReply("http", `{"method":"GET","url":"https://t.example/children?id=1"}`),
		toolReply("http", `{"method":"GET","url":"https://t.example/children?id=1 AND SLEEP(5)--"}`),
		`{"answer":"Confirmed: baseline 120ms, payload 5230ms - the injection point responds to SLEEP(5). Time-based SQLi verified."}`)
	served := map[string]int{}
	var mu sync.Mutex
	// wrap the scripted provider: the second http call is a real request the
	// agent makes through the tool; timing differences come from the fake
	// executor's results
	var events []ChatEvent
	executor := executorFunc(func(ctx context.Context, call *policy.Call) (*policy.Result, error) {
		mu.Lock()
		served[call.URL]++
		n := served[call.URL]
		mu.Unlock()
		ms := 120
		if strings.Contains(call.URL, "SLEEP") {
			ms = 5230
		}
		_ = n
		return &policy.Result{Framed: fmt.Sprintf("[timing: total %dms]\npage content", ms)}, nil
	})
	ca := &ChatAgent{Pool: sp.pool(t), Exec: executor, MaxTurns: 10}
	ans, err := ca.Run(context.Background(), nil, "verify the time-based SQLi on /children", emitter(&events))
	if err != nil {
		t.Fatal(err)
	}
	if execCalls := len(served); execCalls != 2 {
		t.Fatalf("http tool ran %d times, want 2 (baseline + payload)", execCalls)
	}
	if !strings.Contains(ans, "Confirmed") {
		t.Fatalf("answer: %q", ans)
	}
	calls := 0
	for _, ev := range events {
		if ev.Type == "tool_call" {
			calls++
		}
	}
	if calls < 2 {
		t.Fatalf("tool_call events: %v", eventKinds(events))
	}
}
