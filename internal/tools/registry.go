// Package tools is the v2 engine's tool ecosystem (plan section "Tool
// ecosystem"): a registry of declared tools the planner/worker can discover
// and call. Every execution flows through the policy pipeline; the registry
// only declares HOW a tool runs (in a container vs in-process) and WHAT it
// may touch.
package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"sort"

	"github.com/BakitGumana/zerqon/internal/browserfetch"
	"github.com/BakitGumana/zerqon/internal/evidence"
	"github.com/BakitGumana/zerqon/internal/graph"
	"github.com/BakitGumana/zerqon/internal/policy"
	"github.com/BakitGumana/zerqon/internal/traffic"
)

// Risk is a tool's declared danger level (plan section 5).
type Risk string

const (
	RiskRead        Risk = "read"
	RiskWrite       Risk = "write"
	RiskNetwork     Risk = "network"
	RiskDestructive Risk = "destructive"
)

// Tool is one declared capability.
type Tool interface {
	Name() string
	// Describe returns the tool's JSON schema for model discovery.
	Describe() json.RawMessage
	Risk() Risk
	// Run executes the tool. It never bypasses the pipeline: the pipeline
	// gates the call BEFORE Run sees it, and Run's output is framed after.
	Run(ctx context.Context, env *Env, args json.RawMessage) (*Result, error)
}

// Env is what the runtime gives a tool.
type Env struct {
	TaskID   string
	IntentID string
	TaskDir  string // the same dir containers mount at /task
	Traffic  traffic.Store
	Operator policy.Approvals // human-in-the-loop channel
	// Session is the run's authenticated view (memory-only, never
	// persisted). In-process request tools apply it; command-shaped tools
	// never see it (secrets must not ride argv).
	Session *SessionCreds
	// Reauth (optional) re-mints the session when a worker's authenticated
	// request comes back 401/403 mid-campaign (the captured login expired).
	// nil = no live re-login; the request's result stands as-is.
	Reauth *SessionReauther
	// HTTPClient (optional) is the run's egress-guarded HTTP client: its
	// transport refuses dials to metadata/loopback/private space for hosts
	// the operator did not name, on the first request AND on every redirect
	// hop. In-process request tools prefer it over their own default, so an
	// injected "fetch http://169.254.169.254/" or a 302 to an internal host
	// cannot reach the console host's network. Set by BindNetwork; nil = the
	// tool's own default client (unguarded: tests only).
	HTTPClient *http.Client
	// SessionHosts are the hosts Session may be sent to (names, "*.suffix",
	// CIDRs). Empty but non-nil = nowhere. nil = any host the call names, for
	// a chat, which has no fixed target. Set by BindNetwork.
	SessionHosts []string
	// Evidence (B1) lets the worker bind proof to its findings; Graph (B2)
	// gives the worker trace memory over its peers. Both may be nil - the
	// traffic tools report honestly when their store is absent.
	Evidence *evidence.Verifier
	Graph    *graph.Service
	// Findings (B3) is the ingest path: scan-tool output becomes candidate
	// findings through the same program-owned sink as agent reports. Nil =
	// ingest records facts/assets only.
	Findings FindingSubmitter
	// OnProven (optional) is called with a finding's id the moment a bound
	// exchange flips it to verified - the differential held (attack quote
	// present, clean control). The engine credits the proof to the running
	// pass, so a control bound after the finding was reported still confirms
	// the pass's coverage question instead of leaving it pending for a later
	// re-report. nil = no crediting (chat, tests).
	OnProven func(ctx context.Context, findingID string)
	// SharedBrowser (C) routes the browser tool through the console's
	// shared browser: one tab the agent and the operator arbitrate by
	// lease. Nil = the tool launches per-call headless tabs (the classic
	// stateless behavior).
	SharedBrowser *browserfetch.SharedBrowser
	// Rewrites (D3/D4) loads the operator's enabled replay rewrite rules
	// for the traffic_replay tool. Nil = replays stay verbatim.
	Rewrites func(ctx context.Context) ([]traffic.RewriteRule, error)
}

// Result is a tool's raw outcome (the pipeline frames it).
type Result struct {
	Summary   string
	Output    []byte
	TrafficID string
	Status    int // HTTP status when the tool made a request (0 otherwise)
	Tokens    int64
	// TimingBytes is how much of Output is measured durations, which differ
	// on every run. The recorded size leaves them out, so the same answer
	// twice is the same size twice.
	TimingBytes int
}

var timingRE = regexp.MustCompile(`\s*\d+ms\b|\bms=\d+`)

// timingBytes counts the durations in text a tool rendered itself.
func timingBytes(text string) int {
	n := 0
	for _, m := range timingRE.FindAllString(text, -1) {
		n += len(m)
	}
	return n
}

// Entry is a registry slot: the tool plus how it executes.
type Entry struct {
	Tool Tool
	// InProcess marks tools that are not process execution (HTTP, files):
	// they run through the pipeline's in-process boundary instead of a
	// container. Command-shaped tools (bash) leave this false and always
	// hit the sandbox (invariant 8).
	InProcess bool
}

// Registry holds the tool set.
type Registry struct {
	order  []string
	byName map[string]Entry
}

// New returns an empty registry.
func New() *Registry { return &Registry{byName: map[string]Entry{}} }

// Register adds a tool; duplicate names fail loudly.
func (r *Registry) Register(t Tool, inProcess bool) error {
	name := t.Name()
	if name == "" {
		return fmt.Errorf("tools: empty name")
	}
	if _, dup := r.byName[name]; dup {
		return fmt.Errorf("tools: duplicate tool %q", name)
	}
	r.order = append(r.order, name)
	r.byName[name] = Entry{Tool: t, InProcess: inProcess}
	return nil
}

// Get returns an entry.
func (r *Registry) Get(name string) (Entry, bool) {
	e, ok := r.byName[name]
	return e, ok
}

// Names lists the tools in registration order (stable for prompts).
func (r *Registry) Names() []string {
	out := append([]string(nil), r.order...)
	sort.Strings(out)
	return out
}

// Describe renders the tool catalog for model discovery (tool RAG lands with
// the capability ledger; this is the always-available core catalog).
func (r *Registry) Describe() json.RawMessage {
	type toolInfo struct {
		Name        string          `json:"name"`
		Risk        Risk            `json:"risk"`
		InProcess   bool            `json:"in_process"`
		Description json.RawMessage `json:"description"`
	}
	list := make([]toolInfo, 0, len(r.order))
	for _, n := range r.order {
		e := r.byName[n]
		list = append(list, toolInfo{Name: n, Risk: e.Tool.Risk(), InProcess: e.InProcess, Description: e.Tool.Describe()})
	}
	raw, _ := json.Marshal(list)
	return raw
}

// Count returns how many tools are registered.
func (r *Registry) Count() int { return len(r.order) }

// Capability is one tool's OPERATOR-facing description: what the console's
// capabilities panel shows. Describe() is the model's schema; this is the
// human sentence (Summary(), one line, no target/platform specifics).
type Capability struct {
	Name      string `json:"name"`
	Summary   string `json:"summary"`
	Risk      Risk   `json:"risk"`
	InProcess bool   `json:"in_process"`
}

// Capabilities renders the registry as the operator's view of what the AI
// can call: name, plain sentence, risk grade and execution path. Tools
// without a Summary() degrade honestly to their name (nothing invented).
func (r *Registry) Capabilities() []Capability {
	out := make([]Capability, 0, len(r.order))
	for _, n := range r.order {
		e := r.byName[n]
		cap := Capability{Name: n, Risk: e.Tool.Risk(), InProcess: e.InProcess}
		if s, ok := e.Tool.(Summarizer); ok {
			cap.Summary = s.Summary()
		} else {
			cap.Summary = n
		}
		out = append(out, cap)
	}
	return out
}

// Standard assembles the shipped tool set: the in-process tools (http,
// webfetch, files, ask_operator, the intel tier) plus sandboxed bash. The
// engine's runner and the console's agent registry both build from here so
// the UI always matches what a task can actually call.
func Standard() (*Registry, error) {
	r := New()
	for _, t := range []Tool{NewHTTP(), &WebFetch{}, &Files{}, &AskOperator{}, &WebSearch{},
		// Intel tier (phase C): same-origin aggregators + the OSINT pair.
		// In-process like http - request execution, gated by the pipeline.
		APISpec{}, JSHarvest{}, SecHeaders{}, CRTSh{}, CloudBuckets{},
		&Bash{}} {
		inProcess := true
		if _, isBash := t.(*Bash); isBash {
			inProcess = false // command-shaped: always the sandbox (invariant 8)
		}
		if err := r.Register(t, inProcess); err != nil {
			return nil, err
		}
	}
	return r, nil
}
