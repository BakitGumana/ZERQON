package orchestrator

// PolicyTools adapts the policy pipeline to the engine's ToolRunner seam, so
// a worker's ActionTool can only ever execute through the full gate sequence
// (invariant 6). Production wiring builds one of these per task; nothing
// else implements ToolRunner with sandbox access.

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/policy"
)

// PolicyTools is the engine's tool executor.
type PolicyTools struct {
	Pipe *policy.Pipeline
	// Registry marks which tools are in-process (http, files...). Command
	// tools (bash) are absent and always hit the sandbox.
	Registry interface {
		Get(name string) (inProcess bool, ok bool)
	}
}

// toolArgs is the wire shape workers use for tool calls.
type toolArgs struct {
	Command []string `json:"command,omitempty"`
	URL     string   `json:"url,omitempty"`
	Note    string   `json:"note,omitempty"`
}

// Execute runs the call through the pipeline. Declines are reported to the
// worker as a normal tool result (the model must see WHY nothing ran), while
// successes carry the untrusted-framed output.
func (t *PolicyTools) Execute(ctx context.Context, in *core.Intent, call *ToolCall) (*ToolResult, error) {
	if t.Pipe == nil {
		// Fail closed: no pipeline, no execution.
		return nil, fmt.Errorf("policy: no pipeline wired")
	}
	pc := &policy.Call{Tool: call.Name}
	if t.Registry != nil {
		if inProcess, ok := t.Registry.Get(call.Name); ok && inProcess {
			pc.InProcess = true
		}
	}
	if len(call.Args) > 0 {
		var args toolArgs
		if err := json.Unmarshal(call.Args, &args); err == nil {
			pc.Command, pc.URL = args.Command, args.URL
		}
	}
	if pc.Command == nil && pc.URL == "" && len(call.Args) > 0 {
		pc.Args = call.Args
	}
	res, err := t.Pipe.Execute(ctx, &policy.Request{
		TaskID:   in.TaskID,
		IntentID: in.ID,
		Call:     pc,
	})
	if err != nil {
		return nil, err
	}
	if res.DeclinedBy != "" {
		payload, _ := json.Marshal(map[string]any{
			"declined_by": res.DeclinedBy,
			"reason":      res.Reason,
		})
		return &ToolResult{
			Summary: "declined by " + res.DeclinedBy + ": " + res.Reason,
			Payload: payload,
		}, nil
	}
	payload, _ := json.Marshal(map[string]any{
		"exit":       res.ExitCode,
		"output":     res.Framed, // invariant 9: the model sees the frame
		"traffic_id": res.TrafficID,
	})
	return &ToolResult{
		Summary:   fmt.Sprintf("exit=%d bytes=%d", res.ExitCode, len(res.Output)),
		Payload:   payload,
		TrafficID: res.TrafficID,
		Tokens:    res.Tokens,
	}, nil
}
