package tools

// The remaining core tools: webfetch (GET + readable text), files (confined
// to the task dir), ask_operator (human-in-the-loop) and bash (declared
// command-shaped; its executor is the sandbox via the pipeline).

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	nethttp "net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/BakitGumana/zerqon/internal/policy"
)

// ---- webfetch -------------------------------------------------------------

// WebFetch retrieves a URL and returns readable text (tags stripped). The
// raw response is captured to the traffic store like http.
type WebFetch struct {
	HTTP *HTTP
}

func (w *WebFetch) Name() string { return "webfetch" }
func (w *WebFetch) Risk() Risk   { return RiskRead }

func (w *WebFetch) Describe() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{"url":{"type":"string"}},"required":["url"]}`)
}

type webfetchArgs struct {
	URL string `json:"url"`
}

var scriptStyleRE = regexp.MustCompile(`(?is)<(script|style)\b[^>]*>.*?</(script|style)>`)
var tagRE = regexp.MustCompile(`(?s)<[^>]*>`)
var spaceRE = regexp.MustCompile(`\s{2,}`)

func (w *WebFetch) Run(ctx context.Context, env *Env, raw json.RawMessage) (*Result, error) {
	var args webfetchArgs
	if err := json.Unmarshal(raw, &args); err != nil {
		return nil, fmt.Errorf("webfetch: args: %w", err)
	}
	if args.URL == "" {
		return nil, fmt.Errorf("webfetch: url is required")
	}
	http := w.HTTP
	if http == nil {
		http = NewHTTP()
	}
	body, err := json.Marshal(httpArgs{Method: nethttp.MethodGet, URL: args.URL})
	if err != nil {
		return nil, err
	}
	res, err := http.Run(ctx, env, body)
	if err != nil {
		return nil, err
	}
	text := spaceRE.ReplaceAllString(tagRE.ReplaceAllString(scriptStyleRE.ReplaceAllString(string(res.Output), " "), " "), " ")
	return &Result{
		Summary:     fmt.Sprintf("fetched %s (%d chars of text)", args.URL, len(strings.TrimSpace(text))),
		Output:      []byte(strings.TrimSpace(text)),
		TrafficID:   res.TrafficID,
		TimingBytes: res.TimingBytes,
	}, nil
}

// ---- files ----------------------------------------------------------------

// Files reads, writes and lists INSIDE the task directory. The boundary is
// enforced here even though the pipeline also gates the call: a tool that
// cannot escape cannot be argued into escaping.
//
// Risk grade (phase 3 correction): RiskRead, not RiskWrite. The Risk axis
// grades what a tool can do to the TARGET and the world beyond the task
// directory - a confined file tool does neither, and the exploiter's
// write gate must not strip read-only runs of their own evidence ("read it
// back with files"). Execution tools (bash) carry the real risk.
type Files struct{}

func (f *Files) Name() string { return "files" }
func (f *Files) Risk() Risk   { return RiskRead }

func (f *Files) Describe() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "properties": {
    "op":      {"type": "string", "enum": ["read","write","list"]},
    "path":    {"type": "string"},
    "content": {"type": "string"}
  },
  "required": ["op", "path"]
}`)
}

type filesArgs struct {
	Op      string `json:"op"`
	Path    string `json:"path"`
	Content string `json:"content,omitempty"`
}

func (f *Files) Run(ctx context.Context, env *Env, raw json.RawMessage) (*Result, error) {
	var args filesArgs
	if err := json.Unmarshal(raw, &args); err != nil {
		return nil, fmt.Errorf("files: args: %w", err)
	}
	if env.TaskDir == "" {
		return nil, fmt.Errorf("files: no task directory wired")
	}
	root, err := filepath.Abs(env.TaskDir)
	if err != nil {
		return nil, err
	}
	target, err := resolveTaskFilePath(root, args.Path)
	if err != nil {
		return nil, err
	}
	switch args.Op {
	case "read":
		data, err := os.ReadFile(target)
		if errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("files: read: %s does not exist; %s", args.Path, taskFilesHint(root))
		}
		if err != nil {
			return nil, fmt.Errorf("files: read: %w", err)
		}
		return &Result{Summary: fmt.Sprintf("read %s (%d bytes)", args.Path, len(data)), Output: data}, nil
	case "write":
		if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
			return nil, err
		}
		if err := os.WriteFile(target, []byte(args.Content), 0o600); err != nil {
			return nil, fmt.Errorf("files: write: %w", err)
		}
		return &Result{Summary: fmt.Sprintf("wrote %s (%d bytes)", args.Path, len(args.Content)),
			Output: []byte("ok")}, nil
	case "list":
		entries, err := os.ReadDir(target)
		if err != nil {
			return nil, fmt.Errorf("files: list: %w", err)
		}
		var b strings.Builder
		for _, e := range entries {
			kind := "file"
			if e.IsDir() {
				kind = "dir "
			}
			fmt.Fprintf(&b, "%s %s\n", kind, e.Name())
		}
		return &Result{Summary: fmt.Sprintf("listed %s (%d entries)", args.Path, len(entries)), Output: []byte(b.String())}, nil
	default:
		return nil, fmt.Errorf("files: unknown op %q", args.Op)
	}
}

// taskFilesHint names a few files that do exist in the task directory, newest
// first, so a guessed name is corrected in one step.
func taskFilesHint(root string) string {
	const maxNames = 10
	type file struct {
		name string
		mod  time.Time
	}
	var found []file
	entries, _ := os.ReadDir(root) // unreadable reads as empty: this is only a hint
	for _, e := range entries {
		info, err := e.Info()
		if err != nil {
			continue
		}
		name := e.Name()
		if e.IsDir() {
			name += "/"
		}
		found = append(found, file{name, info.ModTime()})
	}
	if len(found) == 0 {
		return "the task directory is empty"
	}
	sort.SliceStable(found, func(i, j int) bool { return found[i].mod.After(found[j].mod) })
	names := make([]string, 0, maxNames)
	for _, f := range found[:min(len(found), maxNames)] {
		names = append(names, f.name)
	}
	hint := "/task has: " + strings.Join(names, ", ")
	if more := len(found) - len(names); more > 0 {
		hint += fmt.Sprintf(" and %d more (use op=list)", more)
	}
	return hint
}

// resolveTaskFilePath maps the path shapes a model uses onto the host task
// directory and confines it there. Models mix the sandbox's /task/... mount
// path, task/... relative forms, the host absolute path printed by the
// output store, and plain relative names; the first three are all task-root
// aliases, and a host absolute path is accepted only when it is already
// inside the root. A full path is never joined onto the root a second time
// (observed live: double-rooted Windows paths failed every files read).
func resolveTaskFilePath(root, raw string) (string, error) {
	p := strings.TrimSpace(raw)
	if p == "" {
		p = "."
	}
	norm := strings.ReplaceAll(p, "\\", "/")
	switch {
	case norm == "/task":
		norm = "."
	case strings.HasPrefix(norm, "/task/"):
		norm = strings.TrimPrefix(norm, "/task/")
	case norm == "task":
		norm = "."
	case strings.HasPrefix(norm, "task/"):
		norm = strings.TrimPrefix(norm, "task/")
	}
	p = filepath.FromSlash(norm)
	target := filepath.Clean(filepath.Join(root, p))
	if filepath.IsAbs(p) {
		// filepath.Join does not discard root for an absolute path on
		// Windows, so handle absolute inputs explicitly before confining.
		target = filepath.Clean(p)
	}
	rel, err := filepath.Rel(root, target)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", fmt.Errorf("files: path %q escapes the task directory", raw)
	}
	return target, nil
}

// ---- ask_operator ----------------------------------------------------------

// AskOperator is the human-in-the-loop tool (inventory 59): the worker asks
// the operator a question and blocks on the approval channel. Deny-closed by
// default; the console's pending queue answers in production.
type AskOperator struct{}

func (a *AskOperator) Name() string { return "ask_operator" }
func (a *AskOperator) Risk() Risk   { return RiskRead }

func (a *AskOperator) Describe() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{"question":{"type":"string"}},"required":["question"]}`)
}

type askArgs struct {
	Question string `json:"question"`
}

func (a *AskOperator) Run(ctx context.Context, env *Env, raw json.RawMessage) (*Result, error) {
	var args askArgs
	if err := json.Unmarshal(raw, &args); err != nil {
		return nil, fmt.Errorf("ask_operator: args: %w", err)
	}
	if strings.TrimSpace(args.Question) == "" {
		return nil, fmt.Errorf("ask_operator: question is required")
	}
	if env.Operator == nil {
		return &Result{Summary: "no operator channel wired",
			Output: []byte("The operator channel is unavailable; continue without asking.")}, nil
	}
	approved, who, err := env.Operator.Request(ctx, &policy.ApprovalRequest{
		TaskID: env.TaskID, IntentID: env.IntentID, Tool: a.Name(), Reason: args.Question,
	})
	if err != nil {
		return nil, fmt.Errorf("ask_operator: %w", err)
	}
	answer := "denied"
	if approved {
		answer = "answered"
	}
	return &Result{
		Summary: fmt.Sprintf("operator (%s) %s", who, answer),
		Output:  []byte(fmt.Sprintf("operator %s %s: %s", who, answer, args.Question)),
	}, nil
}

// ---- bash ------------------------------------------------------------------

// Bash is the command-shaped tool. It has no in-process Run: its execution
// is the sandbox via the pipeline (invariant 8). It exists in the registry
// so the planner can discover it and the pipeline knows it is command-shaped.
type Bash struct{}

func (b *Bash) Name() string { return "bash" }
func (b *Bash) Risk() Risk   { return RiskDestructive }

func (b *Bash) Describe() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{"command":{"type":"array","items":{"type":"string"},"maxItems":64}},"required":["command"]}`)
}

func (b *Bash) Run(ctx context.Context, env *Env, raw json.RawMessage) (*Result, error) {
	return nil, fmt.Errorf("bash: commands execute only in the sandbox via the policy pipeline, never in-process")
}
