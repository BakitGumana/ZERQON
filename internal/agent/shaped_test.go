package agent

// Shaped tools through the chat loop: structured args map onto a
// deterministic argv (the raw command field is ignored for these tools),
// and the sandbox's raw scanner output is parsed into bounded JSON before
// the model sees it, re-framed inside the untrusted boundary.

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/IloveSinigang666/zerqon/internal/policy"
	"github.com/IloveSinigang666/zerqon/internal/tools"
)

// fakeShaped stands in for the recon/discovery wrappers: a command-shaped
// tool that builds argv from structured args and parses its output.
type fakeShaped struct{}

func (fakeShaped) Name() string     { return "fake_scan" }
func (fakeShaped) Risk() tools.Risk { return tools.RiskNetwork }
func (fakeShaped) Describe() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{"host":{"type":"string"}},"required":["host"]}`)
}
func (fakeShaped) Run(ctx context.Context, env *tools.Env, raw json.RawMessage) (*tools.Result, error) {
	return nil, fmt.Errorf("fake_scan: executes only in the sandbox")
}

func (fakeShaped) BuildCommand(args json.RawMessage) ([]string, error) {
	var a struct {
		Host string `json:"host"`
	}
	if err := json.Unmarshal(args, &a); err != nil || strings.TrimSpace(a.Host) == "" {
		return nil, fmt.Errorf("host is required")
	}
	if err := tools.ValidateArg("host", a.Host); err != nil {
		return nil, err
	}
	return []string{"fakescan", "-json", a.Host}, nil
}

func (fakeShaped) ParseOutput(out []byte) ([]byte, error) {
	var rows []map[string]any
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var m map[string]any
		if json.Unmarshal([]byte(line), &m) == nil {
			rows = append(rows, m)
		}
	}
	if rows == nil {
		return out, nil
	}
	return json.Marshal(rows)
}

func shapedRegistry(t *testing.T) *tools.Registry {
	t.Helper()
	reg, err := tools.Standard()
	if err != nil {
		t.Fatal(err)
	}
	if err := reg.Register(fakeShaped{}, false); err != nil {
		t.Fatal(err)
	}
	return reg
}

// The shaped tool's argv comes from BuildCommand; a raw command field in
// the args is ignored, and InProcess stays false (sandbox only).
func TestFillCallShapedTool(t *testing.T) {
	ca := &ChatAgent{Registry: shapedRegistry(t)}
	call := &policy.Call{Tool: "fake_scan", Args: json.RawMessage(`{"host":"t.example","command":["rm","-rf","/"]}`)}
	if err := ca.fillCall(call, call.Args); err != nil {
		t.Fatal(err)
	}
	got := strings.Join(call.Command, " ")
	if got != "fakescan -json t.example" {
		t.Fatalf("argv = %q, want the deterministic build (raw command ignored)", got)
	}
	if call.InProcess {
		t.Fatal("shaped tools are command-shaped: the sandbox runs them")
	}

	// Missing required field: a clean tool error, not a silent pass-through.
	call2 := &policy.Call{Tool: "fake_scan", Args: json.RawMessage(`{}`)}
	if err := ca.fillCall(call2, call2.Args); err == nil {
		t.Fatal("empty args passed the shaped contract")
	}

	// Metacharacters in a structured field: rejected before the sandbox.
	call3 := &policy.Call{Tool: "fake_scan", Args: json.RawMessage(`{"host":"a;b"}`)}
	if err := ca.fillCall(call3, call3.Args); err == nil {
		t.Fatal("metacharacter host passed the shaped contract")
	}

	// Plain tools keep the old mapping (http stays in-process).
	call4 := &policy.Call{Tool: "http", Args: json.RawMessage(`{"method":"GET","url":"https://t.example"}`)}
	if err := ca.fillCall(call4, call4.Args); err != nil {
		t.Fatal(err)
	}
	if !call4.InProcess {
		t.Fatal("http lost its in-process routing")
	}

	// A hallucinated tool (the model invented "answer" to emit its report)
	// dies HERE with the teaching message - never in the sandbox with the
	// misleading "no command shape" error that dead-ends the turn.
	call5 := &policy.Call{Tool: "answer", Args: json.RawMessage(`{"body":"the report"}`)}
	err5 := ca.fillCall(call5, call5.Args)
	if err5 == nil {
		t.Fatal("hallucinated tool accepted")
	}
	if !strings.Contains(err5.Error(), "no tool named") || !strings.Contains(err5.Error(), "reply text") {
		t.Fatalf("error must teach the model what to do instead: %v", err5)
	}
}

// The full loop: raw scanner lines go in, the model sees the parsed JSON
// array re-framed inside the untrusted boundary - the raw text never
// reaches the transcript.
func TestShapedToolOutputParsedAndReframed(t *testing.T) {
	raw := "scan noise line\n{\"host\":\"a.example\",\"open\":true}\n{\"host\":\"b.example\",\"open\":false}\n"
	sp := newScriptedProvider(t,
		toolReply("fake_scan", `{"host":"t.example"}`),
		`{"answer":"scan finished with 2 hosts"}`)
	executor := executorFunc(func(ctx context.Context, call *policy.Call) (*policy.Result, error) {
		return &policy.Result{
			Summary: "fakescan t.example -> exit=0",
			Framed:  "RAW UNPARSED TEXT " + raw,
			Output:  []byte(raw),
		}, nil
	})
	var events []ChatEvent
	ca := &ChatAgent{Pool: sp.pool(t), Exec: executor, Registry: shapedRegistry(t), MaxTurns: 4, Framer: policy.NewBoundary()}
	if _, err := ca.Run(context.Background(), nil, "scan t.example", emitter(&events)); err != nil {
		t.Fatal(err)
	}
	var detail string
	for _, ev := range events {
		if ev.Type == "tool_result" && ev.Tool == "fake_scan" {
			detail = ev.Detail
		}
	}
	if !strings.Contains(detail, `"host":"a.example"`) || !strings.Contains(detail, `"host":"b.example"`) {
		t.Fatalf("parsed hosts missing from the tool result detail: %s", detail)
	}
	if strings.Contains(detail, "scan noise line") {
		t.Fatalf("raw scanner noise leaked into the transcript: %s", detail)
	}
	if !strings.Contains(detail, "untrusted-data") {
		t.Fatalf("parsed output escaped the untrusted boundary: %s", detail)
	}
}
