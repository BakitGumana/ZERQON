package bench

// The v2 campaign bench, tested hermetically: a scripted model drives a
// real campaign (planner + exploiter) against a live target, and the report
// scores what the campaign actually recorded - recall, tokens, terminal
// reason. This is the regression gate's engine room; `zerqon bench --engine
// v2` is its operator face.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/BakitGumana/zerqon/internal/llm"
)

// campaignFakeModel satisfies the full llm.ChatClient the runtime needs.
// ChatJSON scripts the planner; Chat scripts the exploiter's tool loop.
type campaignFakeModel struct {
	planner []string
	chat    []llm.ChatReply
	pi, ci  int
}

func (m *campaignFakeModel) ChatJSON(_ context.Context, _, _ string, out any) (llm.Usage, error) {
	reply := `{"action":"noop"}`
	if m.pi < len(m.planner) {
		reply = m.planner[m.pi]
		m.pi++
	}
	if err := json.Unmarshal([]byte(reply), out); err != nil {
		return llm.Usage{}, err
	}
	return llm.Usage{PromptTokens: 10, CompletionTokens: 2}, nil
}

func (m *campaignFakeModel) Chat(_ context.Context, req *llm.ChatRequest) (*llm.ChatReply, llm.Usage, error) {
	var reply llm.ChatReply
	if m.ci < len(m.chat) {
		reply = m.chat[m.ci]
		m.ci++
	} else {
		reply = llm.ChatReply{Content: "(done)", FinishReason: llm.FinishStop}
	}
	return &reply, llm.Usage{PromptTokens: 20, CompletionTokens: 5}, nil
}
func (m *campaignFakeModel) Model() string                    { return "fake-bench" }
func (m *campaignFakeModel) Health(ctx context.Context) error { return nil }
func (m *campaignFakeModel) Tags(ctx context.Context) ([]string, error) {
	return nil, nil
}
func (m *campaignFakeModel) Embed(ctx context.Context, texts []string) ([][]float32, error) {
	return make([][]float32, len(texts)), nil
}

func TestRunCampaignCaseScoresTheCampaign(t *testing.T) {
	// Unit tests carry no docker daemon: name the dev posture explicitly
	// (the enforced egress default fails closed without a boundary).
	t.Setenv("ZERQON_WORKER_NET", "open")
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<html><body>campaign fixture</body></html>`))
	}))
	defer target.Close()

	model := &campaignFakeModel{
		planner: []string{
			// The round-0 goal decomposer consumes the first ChatJSON reply
			// (the split runs before the first planner turn).
			`{"goals":[{"title":"Prove the planted exposure","body":"the /secret exposure is reported from recorded evidence"}]}`,
			`{"action":"add_intents","intents":[{"kind":"exploit","objective":"probe the fixture and report","approach":"fetch /secret and report the planted exposure","expected":"a definitive observable signal","evidence_expectation":"http_exchange"}],"reason":"start"}`,
			// The campaign ends the way the AI planner is instructed to:
			// once the pass reported its finding, finish the task.
			`{"action":"finish","reason":"goal proved"}`,
		},
		chat: []llm.ChatReply{
			{ToolCalls: []llm.ToolCall{{ID: "e1", Name: "report_finding",
				Args: json.RawMessage(`{"title":"Exposed admin export","severity":"high","description":"planted for the bench","asset":"` + target.URL + `/secret"}`)}}, FinishReason: llm.FinishToolCalls},
			{ToolCalls: []llm.ToolCall{{ID: "e2", Name: "finish",
				Args: json.RawMessage(`{"summary":"done"}`)}}, FinishReason: llm.FinishToolCalls},
		},
	}

	c := Case{
		Name:   "campaign-bench",
		Target: target.URL,
		Mode:   "safe",
		Planted: []Planted{
			{Path: "/secret", Note: "the planted exposure"},
		},
	}
	rep, err := RunCampaignCase(context.Background(), c, CampaignOptions{Planner: "llm"}, model)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Findings == 0 {
		t.Fatalf("campaign recorded no findings: %+v", rep)
	}
	if rep.Recall != 1 {
		t.Fatalf("recall = %.2f, want 1 (%+v)", rep.Recall, rep.FN)
	}
	if rep.Terminal == "" {
		t.Fatal("no terminal reason recorded")
	}
	if rep.Tokens <= 0 {
		t.Fatalf("token accounting empty: %d", rep.Tokens)
	}
	if rep.Intents < 1 {
		t.Fatalf("intent count: %d", rep.Intents)
	}
}

func TestRunCampaignCaseNeedsModel(t *testing.T) {
	t.Setenv("ZERQON_WORKER_NET", "open")
	c := Case{Name: "x", Target: "https://x.example", Planted: []Planted{{Path: "/"}}}
	if _, err := RunCampaignCase(context.Background(), c, CampaignOptions{}, nil); err == nil {
		t.Fatal("nil model accepted")
	}
	// A bounded timeout: the campaign context dies, the run reports the
	// failure instead of hanging.
	model := &campaignFakeModel{planner: []string{`{"action":"add_intents","intents":[{"kind":"exploit","objective":"hang"}]}`}}
	c.Target = "https://127.0.0.1:1" // dead target: the pass fails fast
	rep, err := RunCampaignCase(context.Background(), c, CampaignOptions{Planner: "llm", Timeout: 5 * time.Second}, model)
	if err != nil {
		t.Fatalf("dead-target campaign should end honestly, got error: %v", err)
	}
	if rep.Terminal == "" {
		t.Fatal("dead-target campaign recorded no terminal reason")
	}
}
