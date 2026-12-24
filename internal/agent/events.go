package agent

// AgentEvent is one line of an agent's live transcript (v3 C3): what the
// model is thinking, what the dispatcher sent, what it skipped. Runs emit
// them through the injected Emitter; the console fans them out over a
// WebSocket to the Mission Control terminal and the TUI prints them to
// stdout. The agent package stays transport-agnostic: an Emitter is just
// a function, nil = silent (tests, CLI without a terminal).

import "time"

// Event kinds. The terminal renders each with its own style; the store
// keeps the same vocabulary in agent_log.kind so history replays
// faithfully after a restart.
const (
	EventThink    = "think"    // the model's reasoning for its next move
	EventProbe    = "probe"    // a request went out
	EventSkip     = "skip"     // dispatcher/validation skip - logged, fed back, never repeated
	EventSignal   = "signal"   // baseline-diff hit (C4): the endpoint behaved differently
	EventFind     = "find"     // an immediate suspected finding landed with evidence
	EventCanary   = "canary"   // session health check (C8): OK | re-authed | lost
	EventDeclined = "declined" // operator declined a tier-2 write
	EventSummary  = "summary"  // end-of-run campaign summary
	EventDone     = "done"     // run finished (text = stopped reason, if any)
	EventError    = "error"    // run-level failure
)

// AgentEvent is one transcript line.
type AgentEvent struct {
	At      *time.Time `json:"at,omitempty"` // stamped by the hub on publish
	RunID   string     `json:"run_id"`       // scan id or scrape id
	RunKind string     `json:"run_kind"`     // scan | crawl
	Kind    string     `json:"kind"`
	Step    int        `json:"step,omitempty"`
	Text    string     `json:"text,omitempty"`
	URL     string     `json:"url,omitempty"`
	Status  int        `json:"status,omitempty"`
}

// Emitter receives one event per transcript line. nil = silent.
type Emitter func(AgentEvent)
