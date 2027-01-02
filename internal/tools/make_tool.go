package tools

// make_tool (M2): when the catalog has a gap, the model writes a BOUNDED
// script into the task directory and registers it as a task-scoped tool
// with a declared schema - reusable evidence-producing infrastructure for
// the rest of the campaign instead of a one-off bash line lost in the
// transcript.
//
// Guards, all program-owned: the name is namespaced (mk_), the script is
// size-capped and written into the task's own sandbox directory (mounted
// at /task, dead with the campaign), the declared parameters schema is
// bounded JSON Schema, registration is capped per campaign, and the built
// tool is WRITE-CLASS - it executes through the same policy pipeline as
// every other command (the write gate applies; a safe-mode campaign can
// define tools but never run them). The interception rules see the script
// BODY, not just its name: an ask- or deny-ruled binary inside a script is
// gated exactly as if it had been called directly.

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// makeTool bounds.
const (
	makeToolMaxScript  = 8192 // bytes
	makeToolMaxSchema  = 4096 // bytes
	makeToolMaxDesc    = 200
	makeToolMaxPerTask = 8
	makeToolPrefix     = "mk_"
	makeToolDir        = "scripts"
)

var makeToolNameRe = regexp.MustCompile(`^mk_[a-z0-9_]{1,40}$`)
var makeArgKeyRe = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)

// MakeTool is make_tool: the model's tool author.
type MakeTool struct {
	reg *Registry
}

func (t *MakeTool) SetRegistry(r *Registry) { t.reg = r }

func (t *MakeTool) Name() string { return "make_tool" }
func (t *MakeTool) Risk() Risk   { return RiskRead } // registration is bookkeeping; the SCRIPT is write-class

func (t *MakeTool) Summary() string {
	return "Author a task-scoped tool: a bounded script + declared schema, registered for this campaign (the script runs write-gated through the sandbox)."
}

func (t *MakeTool) Describe() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "properties": {
    "name":        {"type": "string", "pattern": "^mk_[a-z0-9_]{1,40}$", "description": "tool name, mk_ prefixed"},
    "description": {"type": "string", "description": "what the tool does and when to use it (1-200 chars)"},
    "parameters":  {"type": "object", "description": "JSON Schema for the tool's arguments (bounded)"},
    "script":      {"type": "string", "description": "bash script body, run from /task. Arguments arrive as key=value argv entries, not flags: read them with  for kv in \"$@\"; do declare \"$kv\"; done  and then quote every use, e.g. \"$url\""}
  },
  "required": ["name", "description", "parameters", "script"]
}`)
}

// makeToolArgs is the registration request.
type makeToolArgs struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	Parameters  json.RawMessage `json:"parameters"`
	Script      string          `json:"script"`
}

// scriptTool is one model-authored task-scoped tool: command-shaped (it
// runs through the sandbox), write-class (the write gate applies), dead
// with the campaign (the script lives in the task directory).
type scriptTool struct {
	name      string
	desc      string
	schema    json.RawMessage
	container string // the script path INSIDE the worker (/task/...)
	hostPath  string // the same file on the host
	script    string // the body as registered
}

// ScriptBody returns the registered body, which the policy rules classify at
// call time: the rendered argv only names the script file.
func (s *scriptTool) ScriptBody() string { return s.script }

func (s *scriptTool) Name() string { return s.name }
func (s *scriptTool) Risk() Risk   { return RiskWrite }

func (s *scriptTool) Describe() json.RawMessage { return s.schema }

// Run is never called: command-shaped tools execute through the sandbox
// (the loop renders argv via BuildCommand and the pipeline runs it).
func (s *scriptTool) Run(ctx context.Context, env *Env, raw json.RawMessage) (*Result, error) {
	return nil, fmt.Errorf("%s: command-shaped - it runs through the sandbox", s.name)
}

// BuildCommand renders the model's structured arguments as bounded argv:
// bash <script> KEY=VALUE... (sorted keys, capped count and size).
func (s *scriptTool) BuildCommand(raw json.RawMessage) ([]string, error) {
	// The task directory is writable from the sandbox. A body that changed
	// since registration is not the one the rules are about to classify.
	if onDisk, err := os.ReadFile(s.hostPath); err != nil {
		return nil, fmt.Errorf("%s: read script: %w", s.name, err)
	} else if string(onDisk) != s.script {
		return nil, fmt.Errorf("%s: the script changed since registration - tools are immutable, author a new mk_<variant>", s.name)
	}
	var args map[string]any
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &args); err != nil {
			return nil, fmt.Errorf("%s: args: %w", s.name, err)
		}
	}
	if len(args) > 16 {
		return nil, fmt.Errorf("%s: at most 16 arguments", s.name)
	}
	keys := make([]string, 0, len(args))
	for k := range args {
		if !makeArgKeyRe.MatchString(k) {
			return nil, fmt.Errorf("%s: arg key %q is not [a-z0-9_]+", s.name, k)
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	argv := []string{"bash", s.container}
	for _, k := range keys {
		v := fmt.Sprint(args[k])
		if len(v) > 1024 {
			return nil, fmt.Errorf("%s: argument %s exceeds 1KB", s.name, k)
		}
		if strings.ContainsAny(v, "\x00") {
			return nil, fmt.Errorf("%s: argument %s contains NUL", s.name, k)
		}
		argv = append(argv, k+"="+v)
	}
	return argv, nil
}

// Run registers one model-authored tool. Validation is hostile and
// specific: name grammar, bounded script and schema, per-campaign cap,
// duplicate refusal. The script is written into the task's own sandbox
// directory - it dies with the campaign.
func (t *MakeTool) Run(ctx context.Context, env *Env, raw json.RawMessage) (*Result, error) {
	if t == nil || t.reg == nil {
		return nil, fmt.Errorf("make_tool: no registry wired")
	}
	if env == nil || strings.TrimSpace(env.TaskDir) == "" {
		return nil, fmt.Errorf("make_tool: no task directory wired")
	}
	var a makeToolArgs
	if err := json.Unmarshal(raw, &a); err != nil {
		return nil, fmt.Errorf("make_tool: %w", err)
	}
	name := strings.TrimSpace(a.Name)
	if !makeToolNameRe.MatchString(name) {
		return nil, fmt.Errorf("make_tool: name must match mk_[a-z0-9_]{1,40} (got %q)", name)
	}
	desc := strings.TrimSpace(a.Description)
	if desc == "" || len(desc) > makeToolMaxDesc {
		return nil, fmt.Errorf("make_tool: description must be 1-%d chars", makeToolMaxDesc)
	}
	script := a.Script
	if strings.TrimSpace(script) == "" {
		return nil, fmt.Errorf("make_tool: empty script")
	}
	if len(script) > makeToolMaxScript {
		return nil, fmt.Errorf("make_tool: script exceeds %d bytes - a tool is a bounded helper, not a program", makeToolMaxScript)
	}
	if strings.ContainsRune(script, '\x00') {
		return nil, fmt.Errorf("make_tool: script contains NUL")
	}
	schema := a.Parameters
	if len(schema) == 0 {
		schema = json.RawMessage(`{"type":"object","properties":{}}`)
	}
	if len(schema) > makeToolMaxSchema {
		return nil, fmt.Errorf("make_tool: parameters schema exceeds %d bytes", makeToolMaxSchema)
	}
	var schemaCheck map[string]any
	if err := json.Unmarshal(schema, &schemaCheck); err != nil {
		return nil, fmt.Errorf("make_tool: parameters is not valid JSON: %w", err)
	}
	// Per-campaign cap: a bounded number of model-authored tools.
	mk := 0
	for _, n := range t.reg.Names() {
		if strings.HasPrefix(n, makeToolPrefix) {
			mk++
		}
	}
	if mk >= makeToolMaxPerTask {
		return nil, fmt.Errorf("make_tool: %d task tools already registered (cap %d) - retire one before authoring another", mk, makeToolMaxPerTask)
	}
	if _, dup := t.reg.Get(name); dup {
		return nil, fmt.Errorf("make_tool: tool %q already registered - tools are immutable, author mk_<variant> instead", name)
	}

	dir := filepath.Join(env.TaskDir, makeToolDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("make_tool: script dir: %w", err)
	}
	hostPath := filepath.Join(dir, name+".sh")
	if err := os.WriteFile(hostPath, []byte(script), 0o700); err != nil {
		return nil, fmt.Errorf("make_tool: write script: %w", err)
	}
	container := "/task/" + makeToolDir + "/" + name + ".sh"
	if err := t.reg.Register(&scriptTool{
		name: name, desc: desc, schema: json.RawMessage(schema), container: container,
		hostPath: hostPath, script: script,
	}, false); err != nil {
		return nil, fmt.Errorf("make_tool: register: %w", err)
	}
	return &Result{
		Summary: fmt.Sprintf("registered task tool %q (%d args schema) - it runs WRITE-GATED through the sandbox; call it like any catalog tool", name, len(schemaCheck)),
		Output:  []byte(fmt.Sprintf("script: %s\ncontainer path: %s\nclass: write (the write gate applies - safe-mode runs can define but not execute)", hostPath, container)),
	}, nil
}
