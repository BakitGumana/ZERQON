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
	"github.com/IloveSinigang666/zerqon/internal/tools"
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

// TestChatAgentEnvironmentFailureIsNotAResult: docker's own failures are
// not tool results. The retry must actually run again (the repeat guard
// only guards successful repeats), the model must get the unavailability
// notice instead of a fake result, and nothing may enter the session as
// evidence.
func TestChatAgentEnvironmentFailureIsNotAResult(t *testing.T) {
	sp := newScriptedProvider(t,
		toolReply("bash", `{"command":["nmap","-Pn","10.0.0.5"]}`),
		toolReply("bash", `{"command":["nmap","-Pn","10.0.0.5"]}`),
		`{"answer":"bash could not run in this deployment; no scan was performed."}`)
	var attempts int
	exec := executorFunc(func(ctx context.Context, call *policy.Call) (*policy.Result, error) {
		attempts++
		// The execution layer itself fails: docker exit 125, no command ran.
		return &policy.Result{ExitCode: 125, Output: []byte(dockerNoImage + "\n")}, nil
	})

	var events []ChatEvent
	ca := &ChatAgent{Pool: sp.pool(t), Exec: exec, MaxTurns: 4}
	ans, err := ca.Run(context.Background(), nil, "scan the host", emitter(&events))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(ans, "could not run") {
		t.Fatalf("answer: %q", ans)
	}
	// The retry was EXECUTED again, not swallowed by the repeat guard.
	if attempts != 2 {
		t.Fatalf("bash attempts = %d, want 2 (the retry must reach the executor)", attempts)
	}
	for _, ev := range events {
		if strings.Contains(ev.Summary, "skipped (repeated call)") {
			t.Fatalf("an environment failure was treated as a repeated result: %+v", ev)
		}
	}
	if !containsSummaries(events, "unavailable (environment)") {
		t.Fatal("no environment-unavailability event reached the operator feed")
	}
}

// TestChatAgentForcesToolTurn: a clean-but-lazy answer to an action request
// (zero attempts) is pushed to the tools twice, then passes - the gate
// teaches without deadlocking.
func TestChatAgentForcesToolTurn(t *testing.T) {
	sp := newScriptedProvider(t,
		`{"answer":"The finding is about an exposed application id in the client asset."}`,
		`{"answer":"The finding is about an exposed application id in the client asset."}`,
		`{"answer":"The finding is about an exposed application id in the client asset."}`)
	calls := 0
	exec := executorFunc(func(ctx context.Context, call *policy.Call) (*policy.Result, error) {
		calls++
		return &policy.Result{Framed: "page source", ExitCode: 0, Output: []byte("appId=abc")}, nil
	})

	var events []ChatEvent
	ca := &ChatAgent{Pool: sp.pool(t), Exec: exec, MaxTurns: 6}
	ans, err := ca.Run(context.Background(), nil, "extract the student data now", emitter(&events))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(ans, "exposed application id") {
		t.Fatalf("answer: %q", ans)
	}
	if calls != 0 {
		t.Fatalf("the model never called a tool; the executor saw %d", calls)
	}
	nudges := 0
	for _, ev := range events {
		if ev.Summary == "action requested, nothing run" {
			nudges++
		}
	}
	if nudges != 2 {
		t.Fatalf("lazy-gate nudges = %d, want 2", nudges)
	}
	// A fabrication answer on the same imperative message takes the
	// fabrication path instead: the lazy gate stays quiet.
	sp2 := newScriptedProvider(t,
		`{"answer":"We confirmed the query returns a single row: alice@example.com."}`,
		`{"answer":"We confirmed the query returns a single row: alice@example.com."}`)
	var events2 []ChatEvent
	ca2 := &ChatAgent{Pool: sp2.pool(t), Exec: exec, MaxTurns: 4}
	ans2, err := ca2.Run(context.Background(), nil, "extract the student data now", emitter(&events2))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(ans2, "[unverified]") {
		t.Fatalf("fabrication must win the turn: %q", ans2)
	}
	for _, ev := range events2 {
		if ev.Summary == "action requested, nothing run" {
			t.Fatal("the lazy gate fired on a fabricated answer")
		}
	}
}

// TestChatAgentCorpusDrivesNextCall: the harness harvests the template and
// app id from a fetched page, hands the model filled probe candidates, and
// the model's next http call is the synthesized endpoint.
func TestChatAgentCorpusDrivesNextCall(t *testing.T) {
	loginPage := "function trackPageView() {\n" +
		"    const pageName = getPageNameFromPath(path) || \"home\";\n" +
		"    const appId = \"5f3c9a01d4e7b2086a1c93f4\";\n" +
		"    fetch(`/api/app-logs/${appId}/log-user-in-app/${pageName}`, { method: \"POST\" });"
	sp := newScriptedProvider(t,
		toolReply("http", `{"method":"GET","url":"https://t.example/login"}`),
		toolReply("http", `{"method":"GET","url":"https://t.example/api/app-logs/5f3c9a01d4e7b2086a1c93f4/log-user-in-app/home"}`),
		`{"answer":"The endpoint returned 200 with an empty body."}`)
	var seenURLs []string
	exec := executorFunc(func(ctx context.Context, call *policy.Call) (*policy.Result, error) {
		seenURLs = append(seenURLs, call.URL)
		if strings.HasSuffix(call.URL, "/login") {
			return &policy.Result{Framed: "page source", ExitCode: 0, Output: []byte(loginPage),
				Summary: "200 OK, 200 bytes"}, nil
		}
		return &policy.Result{Framed: "{}", ExitCode: 0, Output: []byte("{}"), Summary: "200 OK, 2 bytes"}, nil
	})

	ca := &ChatAgent{Pool: sp.pool(t), Exec: exec, MaxTurns: 4}
	ans, err := ca.Run(context.Background(), nil, "extract data from the app", func(ChatEvent) {})
	if err != nil {
		t.Fatal(err)
	}
	if len(seenURLs) < 2 {
		t.Fatalf("http calls = %d, want the model's call plus the harness probes", len(seenURLs))
	}
	// The second call is the SYNTHESIZED candidate: template + observed id.
	if !strings.Contains(seenURLs[1], "/api/app-logs/5f3c9a01d4e7b2086a1c93f4/log-user-in-app/") {
		t.Fatalf("the model did not call the synthesized endpoint: %q", seenURLs[1])
	}
	// The transcript carried the probe candidates before that call.
	if !strings.Contains(sp.prompts[1], "probe candidates") ||
		!strings.Contains(sp.prompts[1], "/api/app-logs/5f3c9a01d4e7b2086a1c93f4/log-user-in-app/home") {
		t.Fatalf("the synthesis note did not reach the model's prompt")
	}
	_ = ans
}

// TestChatAgentDisablesStructurallyBrokenTool: a tool that fails the same
// way three times (files has no task dir in chat) is disabled for the
// session instead of eating every remaining turn.
func TestChatAgentDisablesStructurallyBrokenTool(t *testing.T) {
	sp := newScriptedProvider(t,
		toolReply("files", `{"op":"read","path":"/x"}`),
		toolReply("files", `{"op":"read","path":"/x"}`),
		toolReply("files", `{"op":"read","path":"/x"}`),
		toolReply("files", `{"op":"read","path":"/x"}`),
		`{"answer":"the files tool does not work here; from the page source I have no ids."}`)
	attempts := 0
	exec := executorFunc(func(ctx context.Context, call *policy.Call) (*policy.Result, error) {
		attempts++
		return nil, fmt.Errorf("files: no task directory wired")
	})

	var events []ChatEvent
	ca := &ChatAgent{Pool: sp.pool(t), Exec: exec, MaxTurns: 8}
	ans, err := ca.Run(context.Background(), nil, "read the scan results", emitter(&events))
	if err != nil {
		t.Fatal(err)
	}
	// Exactly three real attempts, then the refusal path takes over.
	if attempts != 3 {
		t.Fatalf("dispatches = %d, want 3 (then the tool is disabled)", attempts)
	}
	refusals := 0
	for _, ev := range events {
		if strings.Contains(ev.Summary, "unavailable") {
			refusals++
		}
	}
	if refusals == 0 {
		t.Fatal("no per-tool refusal reached the operator feed")
	}
	_ = ans
}

// TestChatAgentAnswerGateAnnotatesInsteadOfFailing: when the unverified-id
// nudge budget is exhausted, the run annotates the answer instead of
// returning an error - the operator always gets something.
func TestChatAgentAnswerGateAnnotatesInsteadOfFailing(t *testing.T) {
	const example = "6820f3a4e7b91d003c45a1f2"
	sp := newScriptedProvider(t,
		`{"answer":"The spec lists users at /api/apps/`+example+`/entities/User - the id came from the schema."}`,
		`{"answer":"The spec lists users at /api/apps/`+example+`/entities/User - the id came from the schema."}`)
	history := []ChatTurnRecord{
		{Role: "tool", Body: `http: exit=0` + "\n" + `{"openapi":"3.1.0","paths":{"/api/apps/` + example + `/entities/User":{}}}`},
	}
	ca := &ChatAgent{Pool: sp.pool(t), Exec: &fakeExecutor{}, MaxTurns: 4}
	var events []ChatEvent
	ans, err := ca.Run(context.Background(), history, "extract users", emitter(&events))
	if err != nil {
		t.Fatalf("the run must not fail once the gate budget is spent: %v", err)
	}
	if !strings.HasPrefix(ans, "[unverified]") {
		t.Fatalf("the answer must pass annotated, got %q", ans)
	}
	if !strings.Contains(ans, example) {
		t.Fatalf("the model's text must stay visible: %q", ans)
	}
}

func events2() *[]ChatEvent { return &[]ChatEvent{} }

// TestChatAgentAutoProbesCandidates: with an extraction objective, the
// harness executes the top synthesized candidate itself and the REAL
// response reaches the model's transcript - the model never has to copy a
// candidate URL to produce evidence.
func TestChatAgentAutoProbesCandidates(t *testing.T) {
	loginPage := "const appId = \"5f3c9a01d4e7b2086a1c93f4\";\n" +
		"fetch(`/api/apps/${appId}/entities/Student`, { method: \"GET\" });"
	sp := newScriptedProvider(t,
		toolReply("http", `{"method":"GET","url":"https://t.example/login"}`),
		`{"answer":"report what the probes returned"}`)
	var probed []string
	exec := executorFunc(func(ctx context.Context, call *policy.Call) (*policy.Result, error) {
		probed = append(probed, call.URL)
		if strings.HasSuffix(call.URL, "/login") {
			return &policy.Result{Framed: "page", ExitCode: 0,
				Output: []byte(loginPage), Summary: "200 OK, 200 bytes"}, nil
		}
		return &policy.Result{Framed: "rows", ExitCode: 0,
			Output:  []byte(`[{"name":"Real Student","email":"real@uphsl.edu.ph"}]`),
			Summary: "200 OK, 60 bytes"}, nil
	})

	var events []ChatEvent
	ca := &ChatAgent{Pool: sp.pool(t), Exec: exec, MaxTurns: 4}
	ans, err := ca.Run(context.Background(), nil, "extract the student data from https://t.example", emitter(&events))
	if err != nil {
		t.Fatal(err)
	}
	// The harness probed the FILLED candidate (not the model).
	found := false
	for _, u := range probed {
		if strings.Contains(u, "/api/apps/5f3c9a01d4e7b2086a1c93f4/entities/Student") {
			found = true
		}
	}
	if !found {
		t.Fatalf("the filled candidate was never auto-probed: %v", probed)
	}
	// The model's own call + the harness's candidate probes.
	if len(probed) < 2 {
		t.Fatalf("calls = %d, want the model's call plus the harness probes", len(probed))
	}
	// The probe's real response is in the model's transcript: the second
	// prompt carries the auto-probe line with the actual rows.
	if len(sp.prompts) < 2 || !strings.Contains(sp.prompts[len(sp.prompts)-1], "auto-probe GET https://t.example/api/apps/5f3c9a01d4e7b2086a1c93f4/entities/Student") {
		t.Fatalf("the auto-probe result did not reach the model's transcript")
	}
	// And the answer can cite the REAL row without being annotated: the
	// fabrication gate has the probe output as evidence.
	if strings.Contains(ans, "[unverified]") && !strings.Contains(ans, "Real Student") {
		t.Fatalf("real data missing from the answer: %q", ans)
	}
}

func containsSummaries(events []ChatEvent, want string) bool {
	for _, ev := range events {
		if strings.Contains(ev.Summary, want) {
			return true
		}
	}
	return false
}

// TestChatAgentFabricationGate: an answer citing results no tool produced
// gets one nudge; a second offense passes visibly annotated, never as
// trusted data.
func TestChatAgentFabricationGate(t *testing.T) {
	sp := newScriptedProvider(t,
		`{"answer":"We confirmed the query returns a single row: alice@example.com, extracted in 150 ms."}`,
		`{"answer":"We confirmed the query returns a single row: alice@example.com, extracted in 150 ms."}`)
	exec := executorFunc(func(ctx context.Context, call *policy.Call) (*policy.Result, error) {
		return &policy.Result{Framed: "nothing", ExitCode: 0, Output: []byte("no rows")}, nil
	})

	var events []ChatEvent
	ca := &ChatAgent{Pool: sp.pool(t), Exec: exec, MaxTurns: 4}
	ans, err := ca.Run(context.Background(), nil, "extract the student data", emitter(&events))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(ans, "[unverified]") {
		t.Fatalf("second fabrication must pass annotated, got %q", ans)
	}
	if !strings.Contains(ans, "alice@example.com") {
		t.Fatalf("the annotation must keep the model's text visible: %q", ans)
	}
	// The nudge reached the model once (two model turns total).
	if len(sp.prompts) != 2 {
		t.Fatalf("model turns = %d, want 2 (one nudge, then annotated passthrough)", len(sp.prompts))
	}
	if !containsSummaries(events, "unverified claims") {
		t.Fatal("no unverified-claims event reached the operator feed")
	}
}

func TestChatAgentApprovalPendingEvent(t *testing.T) {
	sp := newScriptedProvider(t,
		toolReply("bash", `{"command":["cat","/etc/passwd"]}`),
		`{"answer":"done"}`)
	// a nil result blocks until ctx done - the approval-wait shape; the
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

// "I'll fetch it now..." / "Running the request now..." are promises, not
// answers. The loop must nudge the model into the actual tool call instead of
// ending the turn on the announcement.
func TestChatAgentNudgesAnnouncementIntoAction(t *testing.T) {
	sp := newScriptedProvider(t,
		`{"answer":"I’ll fetch the login page now... Running the request now..."}`,
		`{"tool":"http","args":{"url":"https://t.example/login"},"why":"read the app id from the page source"}`,
		`{"answer":"The app id is in the login page source."}`)
	var calls []*policy.Call
	exec := executorFunc(func(ctx context.Context, call *policy.Call) (*policy.Result, error) {
		calls = append(calls, call)
		return &policy.Result{Framed: "TOOL:http{HTTP/1.1 200 OK}", ExitCode: 0}, nil
	})
	var events []ChatEvent
	ca := &ChatAgent{Pool: sp.pool(t), Exec: exec}
	ans, err := ca.Run(context.Background(), nil, "find the app id on the login page", emitter(&events))
	if err != nil {
		t.Fatal(err)
	}
	if len(calls) != 1 || calls[0].URL != "https://t.example/login" {
		t.Fatalf("tool not called after nudge: %+v", calls)
	}
	if ans != "The app id is in the login page source." {
		t.Fatalf("answer = %q", ans)
	}
	var answers []string
	for _, ev := range events {
		if ev.Type == "answer" {
			answers = append(answers, ev.Body)
		}
	}
	if len(answers) != 1 || answers[0] != ans {
		t.Fatalf("announcement leaked as an answer event: %v", answers)
	}
	if !strings.Contains(sp.lastPrompt(), "announced an action") {
		t.Fatalf("nudge not carried into the prompt:\n%s", sp.lastPrompt())
	}
}

// A malformed tool call (unescaped quotes, bad args) must not be shown as the
// assistant's answer; the parse failure goes back to the model.
func TestChatAgentNudgesMalformedToolCall(t *testing.T) {
	sp := newScriptedProvider(t,
		`{"tool":"bash","args":["bash","-c\",\"curl -s http://t.example/\" && cat"]}`,
		`{"answer":"ok, answer only"}`)
	var events []ChatEvent
	ca := &ChatAgent{Pool: sp.pool(t), Exec: &fakeExecutor{}}
	ans, err := ca.Run(context.Background(), nil, "fetch it", emitter(&events))
	if err != nil {
		t.Fatal(err)
	}
	if ans != "ok, answer only" {
		t.Fatalf("answer = %q", ans)
	}
	for _, ev := range events {
		if ev.Type == "answer" && strings.HasPrefix(strings.TrimSpace(ev.Body), `{"tool"`) {
			t.Fatalf("raw tool JSON leaked as answer: %+v", ev)
		}
	}
}

func TestChatAgentEndlessAnnouncementErrors(t *testing.T) {
	sp := newScriptedProvider(t,
		`{"answer":"Doing it now..."}`,
		`{"answer":"Running the request now..."}`,
		`{"answer":"Fetching it now..."}`)
	var events []ChatEvent
	ca := &ChatAgent{Pool: sp.pool(t), Exec: &fakeExecutor{}}
	if _, err := ca.Run(context.Background(), nil, "do it", emitter(&events)); err == nil {
		t.Fatal("want an error when the model never acts")
	}
	for _, ev := range events {
		if ev.Type == "answer" {
			t.Fatalf("announcement emitted as answer: %+v", ev)
		}
	}
}

// A tool call nested inside an answer string still runs as a tool call.
func TestChatAgentNestedToolCallInAnswer(t *testing.T) {
	sp := newScriptedProvider(t,
		`{"answer":"{\"tool\":\"http\",\"args\":{\"url\":\"https://t.example/x\"},\"why\":\"go\"}"}`,
		`{"answer":"done"}`)
	var calls []*policy.Call
	exec := executorFunc(func(ctx context.Context, call *policy.Call) (*policy.Result, error) {
		calls = append(calls, call)
		return &policy.Result{Framed: "ok", ExitCode: 0}, nil
	})
	ca := &ChatAgent{Pool: sp.pool(t), Exec: exec}
	ans, err := ca.Run(context.Background(), nil, "fetch x", func(ChatEvent) {})
	if err != nil {
		t.Fatal(err)
	}
	if len(calls) != 1 || calls[0].URL != "https://t.example/x" || ans != "done" {
		t.Fatalf("calls=%+v ans=%q", calls, ans)
	}
}

func TestLooksLikeAnnouncement(t *testing.T) {
	yes := []string{
		"Running the request now...",
		"I’ll fetch the login page now.",
		"Great – let’s extract the user data. Running the request now...",
		"Next I'll query the openAPI endpoint again.",
		"Doing it now",
	}
	no := []string{
		"The app id is 000000000000000000000000 in the page source.",
		"The endpoint returned HTTP 404: App not found.",
		"Here are the timings: baseline 120ms, payload 2120ms.",
		"The API server is running now and returned 401 for anonymous requests.",
		"Let me know if you want me to probe the other endpoints next.",
	}
	for _, s := range yes {
		if !looksLikeAnnouncement(s) {
			t.Errorf("missed announcement: %q", s)
		}
	}
	for _, s := range no {
		if looksLikeAnnouncement(s) {
			t.Errorf("false positive announcement: %q", s)
		}
	}
}

func TestSalvageAnswerEnvelope(t *testing.T) {
	in := "{\"answer\": \"line1\\nline2 with \\\"quotes\\\" <a href=\\\"https://x\\\">x</a>\"}"
	if got, ok := salvageAnswerEnvelope(in); !ok || got != "line1\nline2 with \"quotes\" <a href=\"https://x\">x</a>" {
		t.Fatalf("salvage = %q, %v", got, ok)
	}
	truncated := "{\"answer\": \"<pre>\\n<strong>hello</strong>\\nstill going"
	if got, ok := salvageAnswerEnvelope(truncated); !ok || !strings.Contains(got, "<pre>") || !strings.Contains(got, "still going") {
		t.Fatalf("truncated salvage = %q, %v", got, ok)
	}
	if _, ok := salvageAnswerEnvelope("plain text answer"); ok {
		t.Fatal("plain text must not be salvaged")
	}
}

func TestUnverifiedHexIDs(t *testing.T) {
	const real = "000000000000000000000000"
	known := "logo https://media.example/images/public/" + real + "/x.png"
	if got := unverifiedHexIDs("https://t.example/api/apps/6820f3a4e7b91d003c45a1f2/entities/User", known); len(got) != 1 || got[0] != "6820f3a4e7b91d003c45a1f2" {
		t.Fatalf("guessed ids = %v", got)
	}
	if got := unverifiedHexIDs("https://t.example/api/apps/"+real+"/entities/User", known); len(got) != 0 {
		t.Fatalf("real id blocked: %v", got)
	}
}

// Ids from an OpenAPI schema example are not verified evidence: the guard
// must still block them even when the schema is in the conversation history.
func TestChatAgentBlocksSpecExampleID(t *testing.T) {
	const example = "6820f3a4e7b91d003c45a1f2"
	sp := newScriptedProvider(t,
		`{"tool":"http","args":{"url":"https://t.example/api/apps/`+example+`/entities/User"},"why":"from schema"}`,
		`{"answer":"the schema id was only an example; need the live page"}`)
	var calls []*policy.Call
	exec := executorFunc(func(ctx context.Context, call *policy.Call) (*policy.Result, error) {
		calls = append(calls, call)
		return &policy.Result{Framed: "ok"}, nil
	})
	history := []ChatTurnRecord{
		{Role: "tool", Body: `http: exit=0` + "\n" + `{"openapi":"3.1.0","paths":{"/api/apps/` + example + `/entities/User":{}}}`},
	}
	var events []ChatEvent
	ca := &ChatAgent{Pool: sp.pool(t), Exec: exec, MaxTurns: 4}
	if _, err := ca.Run(context.Background(), history, "extract users", emitter(&events)); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 0 {
		t.Fatalf("schema example id was sent to the target: %+v", calls)
	}
}

func TestHexIDNote(t *testing.T) {
	html := `<link href="https://media.example/images/public/000000000000000000000000/logo.png"> <a href="/x/000000000000000000000000">x</a>`
	note := hexIDNote(html)
	if !strings.HasPrefix(note, "[chat note]") || !strings.Contains(note, "000000000000000000000000") || strings.Count(note, "000000000000000000000000") != 1 {
		t.Fatalf("note = %q", note)
	}
	spec := `{"openapi":"3.1.0","paths":{"/api/apps/6820f3a4e7b91d003c45a1f2/entities/User":{}}}`
	if note := hexIDNote(spec); !strings.Contains(note, "examples/placeholders") {
		t.Fatalf("spec note = %q", note)
	}
	if !looksLikeAPISpec("http: exit=0\n" + spec) {
		t.Fatal("spec not detected through persisted tool prefix")
	}
}

// A guessed app id in a URL is blocked before any request leaves the box.
func TestChatAgentBlocksGuessedID(t *testing.T) {
	const realID = "000000000000000000000000"
	sp := newScriptedProvider(t,
		`{"tool":"http","args":{"url":"https://t.example/api/apps/6820f3a4e7b91d003c45a1f2/entities/User"},"why":"use it"}`,
		`{"tool":"http","args":{"url":"https://t.example/api/apps/`+realID+`/entities/User"},"why":"use the id from the page"}`,
		`{"answer":"401 authentication required"}`)
	var calls []*policy.Call
	exec := executorFunc(func(ctx context.Context, call *policy.Call) (*policy.Result, error) {
		calls = append(calls, call)
		return &policy.Result{Framed: `{"message":"Authentication required"}`, ExitCode: 0}, nil
	})
	var events []ChatEvent
	ca := &ChatAgent{
		Pool: sp.pool(t), Exec: exec, MaxTurns: 6,
		Grounding: "GROUNDING\nlogo https://media.example/images/public/" + realID + "/logo.png\n",
	}
	ans, err := ca.Run(context.Background(), nil, "extract users", emitter(&events))
	if err != nil {
		t.Fatal(err)
	}
	if ans != "401 authentication required" {
		t.Fatalf("answer = %q", ans)
	}
	if len(calls) != 1 || !strings.Contains(calls[0].URL, realID) {
		t.Fatalf("guessed id was sent or real id skipped: %+v", calls)
	}
}

// Chat must never block on ask_operator's Approvals card; the model is told to
// fetch facts itself or ask in its final answer.
func TestChatAgentBlocksAskOperator(t *testing.T) {
	sp := newScriptedProvider(t,
		`{"tool":"ask_operator","args":{"question":"what is the app_id?"},"why":"need it"}`,
		`{"tool":"http","args":{"url":"https://t.example/"},"why":"read the source"}`,
		`{"answer":"the app id is on the login page."}`)
	var calls []*policy.Call
	exec := executorFunc(func(ctx context.Context, call *policy.Call) (*policy.Result, error) {
		calls = append(calls, call)
		return &policy.Result{Framed: "ok", ExitCode: 0}, nil
	})
	var events []ChatEvent
	ca := &ChatAgent{Pool: sp.pool(t), Exec: exec, MaxTurns: 6}
	ans, err := ca.Run(context.Background(), nil, "extract users", emitter(&events))
	if err != nil {
		t.Fatal(err)
	}
	if ans != "the app id is on the login page." {
		t.Fatalf("answer = %q", ans)
	}
	if len(calls) != 1 || calls[0].Tool != "http" {
		t.Fatalf("ask_operator must not execute; calls=%+v", calls)
	}
	for _, ev := range events {
		if ev.Type == "tool_call" && ev.Tool == "ask_operator" {
			t.Fatalf("ask_operator announced: %+v", ev)
		}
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
		toolReply("http", `{"method":"GET","url":"https://t.example/admin/settings.py"}`),
		toolReply("http", `{"method":"GET","url":"https://t.example/admin/settings.py"}`),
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
		out := fmt.Sprintf("[timing: total %dms]\npage content", ms)
		return &policy.Result{Framed: out, Output: []byte(out), Summary: fmt.Sprintf("%d ms, 200 OK", ms)}, nil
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

// newScriptedOllama speaks Ollama's /api/chat wire, replying with queued raw
// JSON bodies (native tool_calls). Used to pin the native chat loop.
func newScriptedOllama(t *testing.T, replies ...string) *httptest.Server {
	t.Helper()
	var mu sync.Mutex
	next := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/chat" {
			http.NotFound(w, r)
			return
		}
		mu.Lock()
		reply := `{"message":{"content":""}}`
		if next < len(replies) {
			reply = replies[next]
			next++
		}
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(reply))
	}))
	t.Cleanup(srv.Close)
	return srv
}

// Native tool calling (Ollama): structured tool_calls chain login page -> app
// id -> users endpoint -> answer tool without hand-written JSON envelopes.
func TestChatAgentNativeToolCalling(t *testing.T) {
	const realID = "000000000000000000000000"
	srv := newScriptedOllama(t,
		`{"message":{"content":"fetching login page","tool_calls":[{"id":"c1","function":{"name":"http","arguments":{"method":"GET","url":"https://t.example/login"}}}]}}`,
		`{"message":{"content":"calling users","tool_calls":[{"id":"c2","function":{"name":"http","arguments":{"method":"GET","url":"https://t.example/api/apps/`+realID+`/entities/User"}}}]}}`,
		`{"message":{"content":"","tool_calls":[{"id":"c3","function":{"name":"answer","arguments":{"text":"App id `+realID+`; users endpoint returned 401 Authentication required."}}}]}}`,
	)
	pool := llmpool.New([]llmpool.Profile{{Name: "ollama-test", Format: llmpool.FormatOllama, BaseURL: srv.URL, Model: "qwen-test"}})
	var calls []*policy.Call
	executor := executorFunc(func(ctx context.Context, call *policy.Call) (*policy.Result, error) {
		calls = append(calls, call)
		if strings.Contains(call.URL, "/entities/User") {
			return &policy.Result{
				Framed:   `[timing: total 12ms] {"message":"Authentication required to list users"}`,
				Output:   []byte(`{"message":"Authentication required to list users"}`),
				ExitCode: 0,
			}, nil
		}
		page := fmt.Sprintf(`[timing: total 10ms] <link href="https://media.example/images/public/%s/logo.png">`, realID)
		return &policy.Result{Framed: page, Output: []byte(page), ExitCode: 0}, nil
	})
	var events []ChatEvent
	ca := &ChatAgent{Pool: pool, Exec: executor, MaxTurns: 6}
	ans, err := ca.Run(context.Background(), nil, "find the app id on the login page and query its users", emitter(&events))
	if err != nil {
		t.Fatal(err)
	}
	if len(calls) != 2 {
		t.Fatalf("calls = %d: %+v", len(calls), calls)
	}
	if calls[0].Tool != "http" || calls[0].URL != "https://t.example/login" {
		t.Fatalf("first call = %+v", calls[0])
	}
	if calls[1].Tool != "http" || !strings.Contains(calls[1].URL, "/api/apps/"+realID+"/entities/User") {
		t.Fatalf("second call = %+v", calls[1])
	}
	if !strings.Contains(ans, realID) || !strings.Contains(ans, "401") {
		t.Fatalf("answer = %q", ans)
	}
	var toolCalls int
	for _, ev := range events {
		if ev.Type == "tool_call" {
			toolCalls++
		}
	}
	if toolCalls != 2 {
		t.Fatalf("tool_call events = %d", toolCalls)
	}
}

// Native path also blocks a guessed 24-hex id before it leaves the box.
func TestChatAgentNativeBlocksGuessedID(t *testing.T) {
	srv := newScriptedOllama(t,
		`{"message":{"content":"","tool_calls":[{"id":"c1","function":{"name":"http","arguments":{"method":"GET","url":"https://t.example/api/apps/6820f3a4e7b91d003c45a1f2/entities/User"}}}]}}`,
		`{"message":{"content":"","tool_calls":[{"id":"c2","function":{"name":"answer","arguments":{"text":"blocked: the guessed id was never sent"}}}]}}`,
	)
	pool := llmpool.New([]llmpool.Profile{{Name: "ollama-test", Format: llmpool.FormatOllama, BaseURL: srv.URL, Model: "qwen-test"}})
	var calls []*policy.Call
	executor := executorFunc(func(ctx context.Context, call *policy.Call) (*policy.Result, error) {
		calls = append(calls, call)
		return &policy.Result{Framed: "ok"}, nil
	})
	var events []ChatEvent
	ca := &ChatAgent{Pool: pool, Exec: executor, MaxTurns: 4}
	ans, err := ca.Run(context.Background(), nil, "extract users", emitter(&events))
	if err != nil {
		t.Fatal(err)
	}
	if len(calls) != 0 {
		t.Fatalf("guessed id sent: %+v", calls)
	}
	if !strings.Contains(ans, "blocked") {
		t.Fatalf("answer = %q", ans)
	}
}

// Chat hides tools whose behavior hurts it: ask_operator blocks on
// Approvals, and webfetch strips scripts/tags (losing embedded page ids), so
// both catalogs only expose http. Trusted result metadata (HTTP status) must
// reach the model outside the untrusted frame.
func TestChatHidesToolsAndShowsResultMeta(t *testing.T) {
	reg, err := tools.Standard()
	if err != nil {
		t.Fatal(err)
	}
	for _, catalog := range []string{chatToolCatalog(reg), func() string {
		c := &ChatAgent{Registry: reg}
		raw, _ := json.Marshal(c.nativeToolSpecs())
		return string(raw)
	}()} {
		if !strings.Contains(catalog, `"http"`) {
			t.Fatalf("catalog lost http: %s", catalog)
		}
		if strings.Contains(catalog, `"webfetch"`) || strings.Contains(catalog, `"ask_operator"`) {
			t.Fatalf("catalog leaks hidden tool: %s", catalog)
		}
	}

	sp := newScriptedProvider(t,
		toolReply("http", `{"method":"GET","url":"https://t.example/api/users"}`),
		`{"answer":"401 Authentication required to list users"}`)
	executor := executorFunc(func(ctx context.Context, call *policy.Call) (*policy.Result, error) {
		return &policy.Result{
			Summary: "GET https://t.example/api/users -> 401 (57 bytes, 12ms)",
			Framed:  "untrusted frame body",
			Output:  []byte(`{"message":"Authentication required to list users"}`),
		}, nil
	})
	var events []ChatEvent
	ca := &ChatAgent{Pool: sp.pool(t), Exec: executor, Registry: reg, MaxTurns: 4}
	if _, err := ca.Run(context.Background(), nil, "query the users endpoint", emitter(&events)); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, ev := range events {
		if ev.Type == "tool_result" && strings.Contains(ev.Detail, "[result] GET https://t.example") && strings.Contains(ev.Detail, "-> 401") {
			found = true
		}
	}
	if !found {
		t.Fatalf("tool_result Detail lost trusted status metadata: %+v", events)
	}
}

func TestChatAnswerGuard(t *testing.T) {
	const real = "000000000000000000000000"
	const example = "6820f3a4e7b91d003c45a1f2"
	known := "logo https://media.example/images/public/" + real + "/logo.png"
	if g := chatAnswerGuard("Users: Alice alice@example.com id "+example, known); !strings.Contains(g, example) {
		t.Fatalf("schema example id in answer not caught: %q", g)
	}
	// A HONEST answer about a spec (no invented ids, no invented rows) must
	// pass: the old blanket lastSpec block refused every answer after a
	// spec fetch, which ended runs with "refusing an ungrounded final
	// answer" and gave the operator nothing.
	if g := chatAnswerGuard("The spec lists /api/apps/{app_id}/entities/User; it requires an API key.", known); g != "" {
		t.Fatalf("honest spec answer rejected: %q", g)
	}
	if g := chatAnswerGuard("App id "+real+"; endpoint returned 401.", known); g != "" {
		t.Fatalf("grounded answer rejected: %q", g)
	}
}

// Native path: schema-only answer with example rows must be rejected, then
// the model fetches the real page/id, calls the endpoint, and reports the
// live 401 instead of presenting schema examples as data.
func TestChatAgentNativeRejectsSchemaOnlyAnswer(t *testing.T) {
	const realID = "000000000000000000000000"
	const exampleID = "6820f3a4e7b91d003c45a1f2"
	spec := `{"openapi":"3.1.0","paths":{"/api/apps/{app_id}/entities/User":{"get":{"responses":{"200":{"example":[{"id":"` + exampleID + `","email":"alice@example.com"}]}}}}}}`
	html := `<link href="https://media.example/images/public/` + realID + `/logo.png">`
	srv := newScriptedOllama(t,
		`{"message":{"content":"fetching schema","tool_calls":[{"id":"c1","function":{"name":"http","arguments":{"method":"GET","url":"https://t.example/api/openapi.json"}}}]}}`,
		`{"message":{"content":"","tool_calls":[{"id":"c2","function":{"name":"answer","arguments":{"text":"The API returned users: Alice alice@example.com id `+exampleID+`"}}}]}}`,
		`{"message":{"content":"reading login page source","tool_calls":[{"id":"c3","function":{"name":"http","arguments":{"method":"GET","url":"https://t.example/login"}}}]}}`,
		`{"message":{"content":"calling users","tool_calls":[{"id":"c4","function":{"name":"http","arguments":{"method":"GET","url":"https://t.example/api/apps/`+realID+`/entities/User"}}}]}}`,
		`{"message":{"content":"","tool_calls":[{"id":"c5","function":{"name":"answer","arguments":{"text":"App id `+realID+`; GET /api/apps/`+realID+`/entities/User returned 401 Authentication required to list users."}}}]}}`,
	)
	pool := llmpool.New([]llmpool.Profile{{Name: "ollama-test", Format: llmpool.FormatOllama, BaseURL: srv.URL, Model: "qwen-test"}})
	var calls []*policy.Call
	executor := executorFunc(func(ctx context.Context, call *policy.Call) (*policy.Result, error) {
		calls = append(calls, call)
		switch {
		case strings.Contains(call.URL, "openapi.json"):
			return &policy.Result{Summary: "GET https://t.example/api/openapi.json -> 200", Framed: spec, Output: []byte(spec)}, nil
		case strings.Contains(call.URL, "/entities/User"):
			return &policy.Result{Summary: "GET https://t.example/api/apps/" + realID + "/entities/User -> 401 (57 bytes, 12ms)",
				Framed: `{"message":"Authentication required to list users"}`, Output: []byte(`{"message":"Authentication required to list users"}`)}, nil
		default:
			return &policy.Result{Summary: "GET https://t.example/login -> 200", Framed: html, Output: []byte(html)}, nil
		}
	})
	var events []ChatEvent
	ca := &ChatAgent{Pool: pool, Exec: executor, MaxTurns: 8}
	ans, err := ca.Run(context.Background(), nil, "check whether the app at https://t.example exposes user data", emitter(&events))
	if err != nil {
		t.Fatal(err)
	}
	// schema + login + users, plus the harness's auto-probes of the
	// synthesized candidates (the corpus resolved app_id from the login
	// page, so the spec's routes became probeable).
	usersCall := false
	for _, c := range calls {
		if strings.Contains(c.URL, "/api/apps/"+realID+"/entities/User") {
			usersCall = true
		}
	}
	if len(calls) < 3 || !usersCall {
		t.Fatalf("calls = %d, want schema + login + users (plus harness probes): %+v", len(calls), calls)
	}
	if strings.Contains(ans, exampleID) || strings.Contains(ans, "alice@example.com") {
		t.Fatalf("answer presented schema examples as data: %q", ans)
	}
	if !strings.Contains(ans, "401") || !strings.Contains(ans, realID) {
		t.Fatalf("answer = %q", ans)
	}
}

func TestInvalidAppIDInURL(t *testing.T) {
	if got := invalidAppIDInURL("https://t.example/api/apps/d716b035-b920-4d7e-aed9-6fb2b4b79bf1/entities/User"); got != "d716b035-b920-4d7e-aed9-6fb2b4b79bf1" {
		t.Fatalf("scan uuid not rejected: %q", got)
	}
	if got := invalidAppIDInURL("https://t.example/api/apps/{app_id}/entities/User"); got != "{app_id}" {
		t.Fatalf("placeholder not rejected: %q", got)
	}
	if got := invalidAppIDInURL("https://t.example/api/apps/000000000000000000000000/entities/User"); got != "" {
		t.Fatalf("valid 24-hex app id rejected: %q", got)
	}
	if got := invalidAppIDInURL("https://t.example/login"); got != "" {
		t.Fatalf("unrelated URL rejected: %q", got)
	}
}
