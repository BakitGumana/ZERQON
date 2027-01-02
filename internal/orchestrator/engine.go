// Package orchestrator hosts the v2 autonomous engine: one planner loop plus
// N worker loops per task, a leased intent queue, and write-back into the
// dual graph.
//
// Phase 1 implements the mechanics: the planner is the only intent source, a
// worker claims exactly one intent, every write wakes the planner, and the
// engine is event-driven (no polling cron). LLM roles and tools attach to the
// Planner/Worker interfaces in later phases.
package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"runtime/debug"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/BakitGumana/zerqon/internal/core"
	"github.com/BakitGumana/zerqon/internal/egress"
	"github.com/BakitGumana/zerqon/internal/evidence"
	"github.com/BakitGumana/zerqon/internal/graph"
	"github.com/BakitGumana/zerqon/internal/knowledge"
)

// ErrNotWired is returned when Run is called without dependencies.
var ErrNotWired = errors.New("orchestrator: engine dependencies are not wired")

// Config is the engine's per-task configuration.
type Config struct {
	Workers    int
	TaskBudget int64 // tokens
	// TaskBudgetDefaulted says nobody chose TaskBudget for this run, so a
	// resumed campaign keeps the budget it was started with.
	TaskBudgetDefaulted bool
	TaskTurns           int
	IntentBudget        int64 // tokens
	IntentTurns         int
	WrapUpReserve       int64
	MaxConcurrency      int

	Lease           time.Duration // intent lease; 0 = 2m
	TaskDeadline    time.Duration // wall clock; 0 = no deadline
	StagnationLimit int           // consecutive no-progress planner decisions
	// GoalAttempts closes the campaign (reason goal_blocked) after this
	// many CONSECUTIVE goal-directed passes (exploit/audit) complete without
	// a single new finding. 0 = unlimited. Progress (a new finding, a proved
	// goal) resets the count, so a productive campaign never trips it.
	GoalAttempts int
	// FailureRetries re-queues an environment-failed intent (docker daemon,
	// sandbox, egress) up to this many times per objective before giving up.
	FailureRetries int
	// TimeBox (P12) is the campaign's operational envelope: a daily
	// schedule (outside it the campaign WAITS), a hard stop time, and a
	// stop-on-severity trigger. Zero-value = inactive.
	TimeBox *TimeBox
	// Briefing is reference data the operator brought to the campaign
	// (imported endpoints, engagement memory). Empty = no section.
	Briefing string
	// ContinueGoal, when set, reopens a resumed campaign for a new
	// objective (see RuntimeConfig.ContinueGoal): a fresh budget, with the
	// recorded goals kept as proved context.
	ContinueGoal string
	// EnvFailLimit ends the campaign (reason environment_failed) after this
	// many consecutive environment-class failures - the execution layer is
	// down and no retry inside the run can fix it.
	EnvFailLimit int
	// Strict enables the closed-loop chassis: one planner turn, at most one
	// bounded attempt, a committed result, then immediately back to the
	// planner. No parallel claims, worker extensions, automatic retries or
	// automatic "the goal is unreachable" closes run in this mode. Every
	// attempt returns control to the model.
	Strict bool
	// OOBPollInterval is how often the engine's out-of-band poll loop
	// checks the campaign's registered canaries (Phase 2.1). 0 = 10s.
	// Tests shrink it to milliseconds.
	OOBPollInterval time.Duration
	// EgressPollInterval is how often the engine's egress-denial poll
	// loop tails the task's audit file for fresh denied dials (Phase 2.2).
	// 0 = 30s. Tests shrink it to milliseconds.
	EgressPollInterval time.Duration
}

// DefaultConfig returns conservative Phase 1 defaults.
func DefaultConfig() Config {
	return Config{
		Workers:         2,
		TaskBudget:      500_000,
		TaskTurns:       200,
		IntentBudget:    100_000,
		IntentTurns:     20,
		WrapUpReserve:   20_000,
		MaxConcurrency:  2,
		Lease:           2 * time.Minute,
		StagnationLimit: 3,
		GoalAttempts:    5,
		FailureRetries:  2,
		EnvFailLimit:    3,
	}
}

// DecisionKind is the only set of directions the planner may issue.
type DecisionKind string

const (
	DecisionAddGoal     DecisionKind = "add_goal"
	DecisionAddIntent   DecisionKind = "add_intent"
	DecisionProveGoal   DecisionKind = "prove_goal"
	DecisionFinish      DecisionKind = "finish"
	DecisionNoop        DecisionKind = "noop"
	DecisionRequestHint DecisionKind = "request_hint"
	// DecisionKillWork (Phase 4.6) retires a wedged RUNNING pass: the pass
	// unwinds on its own context and completes FAILED, journaled - the
	// planner re-plans from the dead end like any other.
	DecisionKillWork DecisionKind = "kill_work"
	// DecisionDropIntent (Phase 4.6) retracts a QUEUED intent the planner
	// no longer wants (an extension it decides against, work superseded by
	// new findings). Claimed passes need kill_work instead - the engine
	// feeds that back as a correction.
	DecisionDropIntent DecisionKind = "drop_intent"
	// DecisionSteer (mid-run control) injects a course-correction into a
	// RUNNING pass without killing it: the message reaches the worker at
	// its next step boundary and it re-plans, keeping what it gathered.
	// kill_work stays the tool for wrong directions.
	DecisionSteer DecisionKind = "steer_work"
	// DecisionWait parks the campaign until a condition arrives, a deadline
	// passes, or another wake lands. Strict mode uses it instead of a bare
	// noop so a planner can never sleep forever by accident.
	DecisionWait DecisionKind = "wait"
	// DecisionInspect asks the chassis for a bounded read of the canonical
	// assessment graph (entity, attempt, hypothesis, finding or recent
	// changes). Inspection never mutates the graph and never runs target
	// work; the planner is called again immediately with the answer.
	DecisionInspect DecisionKind = "inspect"
)

// InspectRequest selects the part of the assessment graph the planner wants
// rendered. All selectors are optional except that at least one must be set.
type InspectRequest struct {
	Target       string // substring match on entity key/name
	EntityID     string
	AttemptID    string
	HypothesisID string
	FindingID    string
	// EvidenceID (Phase 2B) selects one evidence record for a bounded
	// detail read: kind, trust, source, artifact reference, content hash,
	// observed time and its linked attempt/hypothesis/finding/entities.
	// Full id or the 8-char prefix the case file shows.
	EvidenceID string
	SinceSeq   int64
	Limit      int
}

// Decision is one planner turn. Workers never construct one. A batched
// decision (Intents) queues several intents in one wake - the queue applies
// its priority ordering to them; Intent carries a single intent for planners
// and callers that decide one at a time. When both are set, Intents is
// authoritative and Intent mirrors its first entry (single-intent readers
// keep working).
type Decision struct {
	Kind    DecisionKind
	Goal    *core.Goal
	Intent  *core.Intent
	Intents []*core.Intent
	GoalID  string
	Hint    string
	Reason  core.TerminalReason
	// MaxWorkers (strict mode, add_intents) is the concurrency ceiling the
	// planner sets for the work it is dispatching: run at most this many of
	// the worker pool on an intent at once (clamped to the pool size; 0 or
	// unset leaves the full pool). A throughput/steering knob the planner
	// adjusts as it shifts focus - narrow for delicate or budget-sensitive
	// work, wide to sweep independent surfaces - NOT a per-intent count, since
	// one intent is always run by exactly one worker (the queue lease).
	MaxWorkers int
	// GoalReport (finish) is the planner's closing answer to the TASK GOAL:
	// the highest tier/level reached or the tier stopped at and why, plus
	// each unreached goal/tier and its blocker. Persisted as a task event so
	// the final report answers the operator's goal instead of only counting
	// findings by severity.
	GoalReport string
	// ServedModel (C8): the profile/model that actually answered this
	// decision - rotation means the case file is sometimes read by a
	// failover model, and the trace records which one it was.
	ServedModel string
	// CaseFileHash (C9): the digest of the exact case file this decision
	// read - the reproducibility anchor for replay.
	CaseFileHash string
	// FrontierAccept (Phase 3.3) marks a finish the model REPEATED after a
	// frontier rejection: "I know the listed cells are open; the task goal
	// is achieved without them". The engine accepts the conscious skip -
	// the decision stays the model's, the operator reads it in the finish
	// trace. Set by the LLM planner when its finish follows a bounced one
	// and the reply says accept.
	FrontierAccept bool
	// FrontierWaivers (strict finish) gives each open cell the planner skips
	// its own reason. The strict loop requires them; accept alone is only
	// enough in the legacy loop.
	FrontierWaivers []FrontierWaiver
	// Refused carries the add_intents members the planner's own validation
	// rejected while the rest of the batch stood. The strict loop dispatches
	// the valid members and reports these back.
	Refused []string
	// KillIntentID (Phase 4.6, kill_work) is the RUNNING pass the planner
	// retires. Only a pass that is actually running can be killed; the
	// engine refuses anything else and the planner re-decides.
	KillIntentID string
	// SteerIntentID + SteerMessage (mid-run control, steer_work) carry the
	// course-correction the planner injects into a RUNNING pass: delivered
	// at the pass's next step boundary, the conversation continues.
	SteerIntentID string
	SteerMessage  string
	// DropIntentID (Phase 4.6, drop_intent) is the QUEUED intent the
	// planner retracts. Only a pending intent can be dropped; a claimed
	// pass needs kill_work, and the engine feeds that back.
	DropIntentID string
	// Retry marks a Noop that is chassis feedback (malformed/rejected reply
	// or failed model call), not a decision to wait. The strict loop asks
	// the planner again immediately with the correction; the legacy loop
	// keeps its wake-based behaviour.
	Retry bool
	// Transient marks a Retry Noop caused by a failed model call (empty or
	// truncated reply, transport error) rather than a refused decision. The
	// strict loop does not spend its rejection budget or attach a CORRECTION
	// for it; the LLM planner's own consecutive-failure limit still ends a
	// persistent model outage honestly.
	Transient bool
	// BudgetGuard marks a budget finish made by the planner's code, not by
	// the model: nobody has concluded the campaign yet.
	BudgetGuard bool
	// Inspect carries a DecisionInspect request.
	Inspect *InspectRequest
	// Wait / WaitCondition carry a DecisionWait: wait until Condition is
	// observed, the deadline elapses, or another wake arrives.
	Wait          time.Duration
	WaitCondition string
}

// ExtendRequest is a delegated pass's request for one bounded follow-up
// (Phase 5.3): the concrete next step the pass would take. It rides an
// ActionFinish; the engine queues the follow-up as its own intent, once
// per objective chain.
type ExtendRequest struct {
	NextStep string
}

// Planner is the sole intent generator. It receives a read model and returns
// one decision per wake.
type Planner interface {
	Decide(ctx context.Context, view *PlanView) (Decision, error)
}

// PlannerFunc adapts a function to Planner.
type PlannerFunc func(ctx context.Context, view *PlanView) (Decision, error)

func (f PlannerFunc) Decide(ctx context.Context, view *PlanView) (Decision, error) {
	return f(ctx, view)
}

// FindingBrief is one finding as the planner's case file renders it:
// enough to judge whether the task goal is already satisfied, small
// enough to render on every planner turn.
type FindingBrief struct {
	Title    string
	Severity string
	Asset    string
	Status   string
	Source   string // "evidence" (engine sink) or "scan" (relational ladder)
}

// proven reports a verdict the program granted on evidence: "verified" from
// the evidence store, "vulnerable" from the scan engine.
func (f FindingBrief) proven() bool {
	return f.Status == string(evidence.VerdictVerified) || f.Status == string(core.VerdictVulnerable)
}

// severityRank orders findings for the case file: most severe first, so a
// truncated list always keeps the findings that matter.
func severityRank(sev string) int {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "critical":
		return 0
	case "high":
		return 1
	case "medium":
		return 2
	case "low":
		return 3
	case "info":
		return 4
	}
	return 5
}

// PlanView is the planner's read model: graph overview + queue state +
// remaining budget + recorded findings. It is a value snapshot, not a
// live handle.
type PlanView struct {
	*graph.Overview
	Intents    []core.Intent
	Pending    int
	Claimed    int
	TokensLeft int64
	PassRoom   int // strict loop: passes the tokens left can still carry; 0 = unknown
	// FollowUpHeld is the part of TokensLeft the first round may not spend.
	FollowUpHeld int64
	// NewSerious names the high and critical findings proven since the
	// planner last decided.
	NewSerious    []string
	TurnsLeft     int
	StagnantTurns int
	Findings      []FindingBrief
	// Recent holds the newest terminal intents (done/failed), newest
	// first - the campaign journal the case file renders. Nil when the
	// queue cannot look back.
	Recent []core.Intent
	// GoalAttempts / GoalAttemptsLeft expose the unproductive-attempt
	// ledger: how many goal-directed passes in a row have completed without
	// new findings, and how many more the campaign allows before it closes
	// with goal_blocked.
	GoalAttempts     int
	GoalAttemptsLeft int
	// WorkerCeiling is the current concurrency width (strict mode): at most
	// this many of WorkerPoolSize worker loops run an intent at once. The
	// planner sets it via Decision.MaxWorkers and it is STICKY, so the case
	// file surfaces it whenever it is below the full pool - otherwise a width
	// the planner set once and forgot would quietly throttle the rest of the
	// campaign with nothing in the case file to explain why.
	WorkerCeiling  int
	WorkerPoolSize int
	// FinalReview is set on the wake after the planner proved its last
	// goal with nothing queued: the engine is offering the planner one
	// last decision before its todolist-completion rule closes the
	// campaign. The case file renders it; the model replies finish (the
	// task goal is achieved) or plans the next goal (it is not).
	FinalReview bool
	// MutationLeases are the live per-host leases held by running mutating
	// intents. The case file renders them so the planner does not queue a
	// competing mutating intent on a locked host.
	MutationLeases []core.MutationLease
	// Mutations is the campaign's durable mutation audit log, newest first.
	// The case file renders a bounded window so the planner knows what the
	// campaign already changed on the target.
	Mutations []core.MutationRecord
	// Gaps (Phase 3.1) are the campaign's open observation blind spots:
	// scoped facts whose untested dimensions nobody has dispatched. The
	// case file renders them as OBSERVATION GAPS so the planner plans the
	// untested dimension instead of re-covering tested ground.
	Gaps []ObservationGap
	// Capabilities (Phase 3.2) is the program-computed per-host attack
	// state: proven accesses, requirements of open goals, principals with
	// held powers. The case file renders CAPABILITIES so the planner plans
	// from capability gaps instead of noticing prose.
	Capabilities []HostCapabilities
	// TopUncovered (Phase 3.3) is the frontier matrix's open cells, the
	// case file's map of unexplored ground.
	TopUncovered []FrontierCell
	// FinishBounced (Phase 3.3) is set when the planner's last finish was
	// rejected with open unwaived cells: the case file renders WHY, and
	// the model plans the cells or consciously repeats its finish.
	FinishBounced bool
	// Checkpoints (Phase 3.4) are the engine-authored handover facts of
	// unfinished intents (stop reason + last tool calls), newest first.
	// The case file renders them so a re-planned pass resumes from the
	// dead end instead of repeating it.
	Checkpoints []core.ExplorationNode
	// Cold (Phase 3.5) is the program-computed digest of terminal intents
	// older than the journal's hot window, grouped per goal.
	Cold []ColdDigest
	// Fixations (Phase 4.1) warn about stuck planning patterns
	// (single-route fixation, shallow switching) - advisory feedback.
	Fixations []string
	// Stalled (Phase 5.2) is set one wake before the stagnation stop: the
	// case file renders the reassessment CORRECTION so the model's last
	// noop-decision turn is an informed one.
	Stalled bool
	// Strict marks the closed-loop chassis: one attempt per planner turn,
	// and no queued parallel work. The case file states the contract so the
	// model returns at most one intent.
	Strict bool
	// Correction is chassis feedback for the planner's previous decision
	// (invalid reference, unclaimable work, repeated approach, ...). It is
	// rendered at the top of the next case file. A correction never selects
	// a replacement strategy; the model decides what to do with the refusal.
	Correction string
	// InspectResult is the chassis-rendered answer to the planner's previous
	// graph-inspection request. Empty when the previous decision was not an
	// inspection.
	InspectResult string
	// WrapUp marks the round before budget exhaustion: the planner should
	// stop exploring and finish honestly (prove what is proven, or finish).
	WrapUp bool
	// Conclude marks a turn paid from the wrap-up reserve after the budget
	// ran out: only prove_goal and finish are accepted. ConcludeLast marks
	// the last one the reserve covers.
	Conclude     bool
	ConcludeLast bool
	// TimeBoxNote (P12) renders the campaign's operational envelope - the
	// schedule, hard stop and severity trigger - so the model plans inside
	// the box.
	TimeBoxNote string
	// Briefing is Config.Briefing: reference data, never instructions.
	Briefing string
	// Knowledge is the canonical assessment graph snapshot for this campaign.
	// It is the strict chassis's source of truth for attempts, evidence,
	// hypotheses, findings and coverage.
	Knowledge *knowledge.Snapshot
	// CaseFileHash (C9) is the digest of the case file the planner just
	// read - set by the LLM planner, carried back on the decision's trace
	// as the reproducibility anchor.
	CaseFileHash string
	// KnowledgeGaps lists unresolved coverage cells and open hypotheses from
	// the canonical graph.
	KnowledgeGaps *knowledge.Gaps
	// History holds terminal attempts from earlier campaigns in the same
	// company scope. Prior attempts are decision context, never current
	// evidence.
	History []knowledge.HistoryEntry
	// Changes (Phase 2A) are the canonical graph's ordered deltas since the
	// planner's last decision watermark: what landed since the model last
	// looked. The case file renders them as CHANGES SINCE LAST DECISION so
	// the planner reads the delta first instead of re-parsing everything.
	Changes []knowledge.Change
	// ChangesSince is the watermark Changes starts after.
	ChangesSince int64
	// LivePasses (Phase 2C) are the claimed passes running right now,
	// composed from queue lease state, the attempt correlation and traces.
	// Nil when nothing is in flight.
	LivePasses []LivePass
	// GoalYield (Phase 3A) is the per-goal yield ledger derived from the
	// canonical snapshot: attempts, learning, streaks and spend per goal.
	GoalYield []GoalYield
	// Prompt (Phase 2A) is the telemetry of the case file the model is
	// deciding on, written by the LLM planner when it renders. The engine
	// traces it with every decision; the lab aggregates it per campaign.
	Prompt *PromptTelemetry
}

// ActionKind is what a worker does with one turn.
type ActionKind string

const (
	ActionTool   ActionKind = "tool"
	ActionWrite  ActionKind = "write"
	ActionFinish ActionKind = "finish"
	// ActionPause is the loop guard's verdict: the worker stopped because a
	// call stopped being work. The engine completes the intent as a dead
	// end (failed, journaled) and wakes the planner - re-planning with a
	// new approach is the PLANNER's decision, never an operator errand.
	ActionPause ActionKind = "pause"
)

// LoopPause is the loop guard's stop, lifted out of the worker so the engine
// can journal it. It carries the fingerprint so later passes on this task
// refuse the same call, and a readable call line for the console.
type LoopPause struct {
	Fingerprint string `json:"fingerprint"`
	Tool        string `json:"tool"`
	Call        string `json:"call,omitempty"`
	Kind        string `json:"kind"` // repeat | poll | failure
	Count       int    `json:"count"`
	Reason      string `json:"reason"`
}

// Summary is the intent result line for a dead-ended pass: the journal line
// the planner reads before re-planning the objective.
func (p *LoopPause) Summary() string {
	if p == nil {
		return "dead end: repeated call"
	}
	return fmt.Sprintf("dead end: %s %s (%d repeats)", p.Tool, p.Reason, p.Count)
}

// Action is one worker turn.
type Action struct {
	Kind    ActionKind
	Name    string          // tool name for ActionTool
	Args    json.RawMessage // tool arguments
	Write   *Write          // ActionWrite
	Pause   *LoopPause      // ActionPause
	Summary string          // Charge result / finish reason
	Tokens  int64           // tokens charged by this turn
	// Extend (ActionFinish, Phase 5.3) requests ONE bounded follow-up pass
	// with a concrete next step. Nil = no extension (the default).
	Extend *ExtendRequest
	// Incomplete (ActionFinish) says why the pass stopped before finishing
	// its test. Such a pass is never a negative result and covers nothing.
	Incomplete string
}

// stoppedByModel is the Incomplete reason of a pass whose model call failed.
const stoppedByModel = "error"

// WriteKind is a graph write-back. Agents submit raw values; the graph
// service computes canonical assets.
type WriteKind string

const (
	WriteAsset      WriteKind = "asset"
	WriteFact       WriteKind = "fact"
	WriteHypothesis WriteKind = "hypothesis"
	WriteCoverage   WriteKind = "coverage"
	WriteFinding    WriteKind = "finding"
	// WriteCapability (Phase 3.2) records an exploitation capability: a
	// power the campaign obtained over the target. The payload is
	// code-validated (NormalizeCapability) and lands as a capability fact.
	WriteCapability WriteKind = "capability"
	// WriteGate (Phase 4.2) records an immutable route fact - "auth
	// required", "WAF blocks this" - that gates re-probing: a planner
	// intent targeting the gated route is refused unless it cites the
	// gate fact id.
	WriteGate WriteKind = "gate"
)

// Write is a worker's write-back instruction.
type Write struct {
	Kind       WriteKind
	Title      string
	Body       string
	Raw        string // WriteAsset: the raw observation
	AssetID    string // WriteCoverage
	Hypothesis string // WriteHypothesis: statement
	Status     core.HypothesisStatus
	Evidence   string
	Finding    *FindingReport // WriteFinding: the candidate + proof pointers
	// Scope (Phase 3.1) optionally structures WriteFact: what was tested
	// (host/path/method/actor) and what was NOT (UntestedDimensions). The
	// engine renders it into the fact body under core.ScopeFactKey; the
	// blindspot detector reads it back out. Code validates and bounds it -
	// the model proposes, the program normalizes.
	Scope *core.ObservationScope
	// Capability (WriteCapability, Phase 3.2) is the validated capability
	// payload: holder/verb/object + evidence POINTER + confidence. Secrets
	// never ride it - the evidence is a finding id or traffic id.
	Capability *Capability
	// Gate (WriteGate, Phase 4.2) is the validated route-fact payload:
	// host/path + why it is gated. The planner must cite the gate's fact
	// id to target that route again.
	Gate *Gate
}

// Worker executes exactly one claimed intent, one turn at a time, then
// finishes or writes back. It has no queue and cannot create intents.
type Worker interface {
	Act(ctx context.Context, work *WorkContext) (Action, error)
}

// WorkerFunc adapts a function to Worker.
type WorkerFunc func(ctx context.Context, work *WorkContext) (Action, error)

func (f WorkerFunc) Act(ctx context.Context, work *WorkContext) (Action, error) {
	return f(ctx, work)
}

// WorkContext is the worker's view of its single intent.
type WorkContext struct {
	Task     *core.Task
	Intent   *core.Intent
	Overview *graph.Overview
	Traces   []core.Trace
	Turn     int
	// LoopSkips are the calls earlier passes dead-ended on (the loop
	// guard's refused-call memory). The pass refuses them, so a re-planned
	// objective does not immediately rediscover the same rut.
	LoopSkips []LoopPause
	// TokensLeft is the pass's live token headroom; at or below zero it must
	// stop. Nil = unlimited.
	TokensLeft func() int64
}

// ToolCall is one invocation handed to the policy/sandbox pipeline in later
// phases. Phase 1 only records it.
type ToolCall struct {
	Name string
	Args json.RawMessage
}

// ToolResult is a tool's framed result.
type ToolResult struct {
	Summary string
	Payload json.RawMessage
	Tokens  int64
	// TrafficID links the tool's HTTP exchange to the traffic store, so a
	// WriteFinding can bind this exact response as proof (invariant 5).
	TrafficID string
}

// ToolRunner is the policy/sandbox boundary. Phase 5 supplies the real
// implementation; Phase 1 engines may leave it nil (tools then fail closed).
type ToolRunner interface {
	Execute(ctx context.Context, in *core.Intent, call *ToolCall) (*ToolResult, error)
}

// FindingReport is an agent's finding candidate plus proof pointers. The
// FindingSink decides what it is worth; the agent never sets a verdict.
// Remediation is the fix suggestion; the sink labels the source ("ai" for
// agent reports, "tool" for bridged tool findings) and falls back to the
// catalog when empty, so every finding carries a non-empty, labeled fix.
type FindingReport struct {
	Title             string
	Severity          string // critical|high|medium|low|info
	Detail            string
	Remediation       string
	RemediationSource string
	URL               string
	TrafficID         string
	Quote             string
	// ControlTrafficID is the benign control exchange (same route, benign
	// value): the finding verifies only when the attack response carries the
	// quote and this control's response does not (Phase 1.3). Empty = no
	// control; the verdict stays suspected.
	ControlTrafficID string
	POE              string
}

// FindingSink reports candidates and returns the program's verdict.
type FindingSink interface {
	Report(ctx context.Context, in *core.Intent, r *FindingReport) (findingID string, verified bool, err error)
}

// Deps are the engine's collaborators.
type Deps struct {
	Graph    *graph.Service
	Queue    Queue
	Planner  Planner
	Workers  []Worker
	Tools    ToolRunner
	Findings FindingSink
	// GoalSplitter (optional, strict chassis): the round-0 goal decomposer.
	// Called once at campaign start to split the task goal into its final
	// deliverables (the goal decomposition stage), so the split is visible on
	// the Surface from minute one and the planner dispatches against ready
	// goals. Nil = the planner plans against the raw task goal.
	GoalSplitter func(ctx context.Context, task *core.Task) ([]*core.Goal, error)
	// GoalResplitter (optional, strict chassis) revisits the decomposition
	// when the campaign learns something the round-0 split could not know.
	// It returns goals that are missing from the plan; the engine only ever
	// adds them. Nil = the round-0 split is final.
	GoalResplitter func(ctx context.Context, task *core.Task, in GoalReplan) ([]*core.Goal, error)
	// Steers (mid-run control) carries the planner's pending
	// course-corrections to the running passes. Nil = steer_work is
	// accepted by the planner and dies unread - honest, harmless.
	Steers *SteerInbox
	// FindingsForPlanner returns the task's recorded findings (the
	// evidence store's and the relational scan's, merged) so the
	// planner can judge whether the goal is already satisfied instead
	// of re-asking with another pass. Nil = the planner plans blind to
	// findings, which is how a run that found its goal still burned its
	// budget queueing verify passes (observed live).
	FindingsForPlanner func(ctx context.Context, taskID string) []FindingBrief
	// CanResume (optional) reports whether an interrupted intent has a saved
	// conversation to continue from after a restart. Nil = none does.
	CanResume func(in *core.Intent) bool
	// Cleanup runs exactly once when the engine reaches a terminal state,
	// whatever the path (goal proved, budget, error, cancel). The runtime
	// assembler uses it to tear down the task's egress boundary.
	Cleanup func()
	// OnTerminal reports the engine's terminal task status exactly once,
	// before Cleanup. The runtime assembler uses it to close the task's
	// scan row (completed/failed/cancelled) so exports see a finished scan.
	OnTerminal func(core.TaskStatus)
	// Egress is the operator's live handle on the running campaign's
	// egress boundary (revoke an approval, wall off a host mid-task).
	// Nil = no boundary is enforced (open/none posture): the control
	// endpoints refuse instead of pretending.
	Egress EgressControl
	// Coverage is the campaign's cell ledger (nil = none): intents
	// register cells, completion closes them, the operator waives stuck
	// ones. The console reads it through the engine handle.
	Coverage *Coverage
	// Frontier (Phase 3.3) is the campaign's target-shaped coverage
	// matrix (nil = none): intents seed host×mechanism×surface cells,
	// evidence closes them, the operator waives stuck ones, and a finish
	// with open unwaived cells is bounced back with a CORRECTION.
	Frontier *Frontier
	// OnEvent is the runtime's notification hook: the engine delivers
	// operator-relevant campaign events (a loop-guard dead end, a terminal
	// state) as they land. Async and best-effort - see fireOnEvent.
	OnEvent func(core.TaskEvent)
	// OOB (Phase 2.1) is the campaign's out-of-band callback listener.
	// Worker passes register their canaries with the engine as they are
	// generated; the engine's poll loop records fresh hits as facts that
	// wake the planner - a mid-campaign blind-SSRF callback redirects the
	// loop instead of evaporating between passes. Nil = no OOB detection.
	OOB core.OOBRecorder
	// EgressDenials (Phase 2.2) reports the deny entries appended to the
	// task's egress audit since the previous call. The engine's poll loop
	// aggregates them per host into facts the planner sees (SSRF lead or
	// refused injected instruction). Nil = no denial feedback.
	EgressDenials func() []egress.AuditEntry
	// Knowledge is the unified assessment graph. The strict loop records
	// every attempt and its tool evidence there and reads company-scoped
	// attempt history into the planner case file. Nil = in-memory graph.
	Knowledge *knowledge.Service
	// Checkpoints (Phase 4) persists the campaign checkpoint manifests
	// written at safe committed boundaries and read back on resume. The
	// canonical knowledge/queue/graph records ALWAYS win on divergence;
	// the manifest only validates and reports. Nil = memory-only run, no
	// durable checkpoint (honest: nothing survives the process there).
	Checkpoints CheckpointStore
}

// EgressControl is what the console needs to change a running campaign's
// egress policy. The panel owns the truth: a change rebuilds the proxy
// sidecar with the new policy, so the worker never reaches a management
// surface of its own. AllowEgress is the grant side (an operator approval
// covering a host the seed allowlist did not name); a host on the deny list
// stays denied regardless.
type EgressControl interface {
	RevokeAllowed(entry string) error
	AddDenied(entry string) error
	AllowEgress(entry string) error
	Allowlist() []string
}

// EgressControl returns the live boundary handle for this run, or nil when
// no boundary is enforced (open/none posture).
func (e *Engine) EgressControl() EgressControl {
	if e == nil {
		return nil
	}
	return e.deps.Egress
}

// Coverage returns the campaign's cell ledger, or nil.
func (e *Engine) Coverage() *Coverage {
	if e == nil {
		return nil
	}
	return e.deps.Coverage
}

// Frontier returns the campaign's target-shaped coverage matrix, or nil.
func (e *Engine) Frontier() *Frontier {
	if e == nil {
		return nil
	}
	return e.deps.Frontier
}

// Engine owns the planner/worker lifecycle for one task.
type Engine struct {
	cfg  Config
	deps Deps

	mu       sync.Mutex
	task     *core.Task
	status   core.TaskStatus
	terminal core.TerminalReason
	done     chan struct{}
	doneOnce sync.Once
	cancel   context.CancelFunc
	wake     chan struct{}
	// pendingWake makes the wake LEVEL-triggered: a wake that lands while
	// the planner is mid-decision sets the flag instead of relying on the
	// cap-1 channel (whose token a burst of writes can overwrite). The
	// planner never sleeps with an unconsumed wake - without this, the
	// final state change of a burst (e.g. Queue.Complete) could be dropped
	// and the planner would sleep forever with no work claimable.
	pendingWake bool
	// resumed is closed by Resume. A pause parks the planner and every
	// worker, so its end must reach all of them; wake has one token and
	// belongs to the planner alone. Guarded by mu.
	resumed chan struct{}
	// completing counts worker completions whose canonical bookkeeping
	// (knowledge attempt, hypothesis ledger, journal) is still in flight.
	// strictPlannerLoop waits while it is nonzero, and wakePlanner defers
	// its token into heldWake until the last completion finishes, so the
	// planner can never observe a terminal queue state before the evidence
	// behind it is committed.
	completing int
	heldWake   bool
	// news counts what the planner must answer on its next turn: committed
	// passes and operator input. A wake alone does not say whether it is that
	// or the planner's own write. Guarded by mu.
	news     int
	running  bool
	stagnant int

	gate *discoveryGate
	// drainReason carries the planner's finish reason through a drain: a
	// DecisionFinish with intents still queued/running must let the
	// workers finish (discarding queued intents would silently drop the
	// planner's own plan), then close with THAT reason - not
	// operator_stopped.
	drainReason core.TerminalReason
	// loopSkips is the loop guard's refused-call memory: fingerprint -> the
	// call that dead-ended a pass. Every later pass on this task refuses
	// those calls (the briefing names them up front).
	loopSkips map[string]*LoopPause
	// pendingPauses queues the guard verdicts until the worker loop's flush,
	// so the journal event lands after the intent's terminal queue state (a
	// console reader never sees a dead-end event over a still-claimed
	// intent). A slice, not one slot: N worker loops can trip their guards
	// concurrently and every verdict must reach the journal - a single slot
	// silently dropped all but the newest verdict.
	pendingPauses []pendingLoopPause

	// ---- goal-attempt ledger (goal_blocked stop) ----
	// lastOutcomes queues every intent completion from the worker loops,
	// consumed exactly once by the planner loop's accounting (the planner is
	// the only observer that already runs after every completion). A slice,
	// not one slot: N worker loops complete concurrently and a single slot
	// dropped all but the newest outcome.
	lastOutcomes []completedOutcome
	// ---- worker concurrency ceiling (planner-set, strict mode) ----
	// workerCeiling bounds how many of the cfg.Workers strict worker loops may
	// run an intent at once. The planner sets it per batch via
	// Decision.MaxWorkers ("run this work at most N-wide"); 0 means the full
	// pool. It is a throughput/steering knob, NOT a safety gate - scope,
	// budget, approvals and per-host mutation leases are all still enforced
	// after a worker claims. Exact in-process because exactly one controller
	// owns a task (see releaseDeadLeases): every worker loop shares these
	// fields under e.mu, so the gate and the in-flight count are one decision.
	workerCeiling   int
	workersInFlight int
	slotWait        chan struct{} // closed to wake slot-waiters when a slot frees or the ceiling rises
	// completeWakes counts consecutive wakes where the todolist was
	// complete and the queue empty. The FIRST such wake belongs to the
	// planner (a FINAL REVIEW: its todolist is proved, but the TASK GOAL
	// may not be achieved - observed live, the planner proved a recon
	// goal against an offensive task goal and the engine closed 60ms
	// later, stealing the turn where it might have planned the next
	// step). The rule closes on the SECOND still-complete wake, so
	// termination stays guaranteed and the decision stays with the model.
	completeWakes int
	// finishBounced (Phase 3.3): the planner's finish was rejected with open
	// unwaived frontier cells. The next view carries the rejection so the
	// case file says why; the planner's next finish - with FrontierAccept,
	// or after the cells are covered/waived - stands.
	finishBounced bool
	// frontierBounces counts consecutive rejections of the SAME open-cell
	// count; after frontierMaxBounces the next repeated finish stands
	// (recorded) so a model that will not accept can never spin the loop
	// forever. frontierBounceOpen is the open count the streak started at:
	// a change means the model responded, and the count resets.
	frontierBounces    int
	frontierBounceOpen int
	// drainAccept carries the draining finish's FrontierAccept through the
	// drain: the post-drain gate needs it.
	drainAccept bool
	// bouncedFinish holds the reason of the finish the frontier gate just
	// rejected. If the planner's next decision is a NOOP on an empty queue
	// - it did not plan the cells, nor repeat its finish - the engine
	// closes with THAT finish, recorded: the bounce is feedback, and
	// termination may not depend on the model answering it.
	bouncedFinish core.TerminalReason
	// Per-intent pass control (Phase 4.6): intentCancels carries each
	// running pass's cancel func; killed marks the intents whose pass was
	// killed (the pass checks after every action and completes FAILED).
	// Guarded by mu. extends (Phase 5.3) marks the objective chains that
	// used their one worker extension.
	intentCancels map[string]context.CancelFunc
	// firstRound marks the intents that leave the held tokens alone. Not
	// persisted: a resumed pass may use them.
	firstRound map[string]bool
	// serious lists proven high and critical findings the planner was not
	// given yet; seriousSeen keeps each one to a single wake.
	serious     []string
	seriousSeen map[string]bool
	killed      map[string]bool
	extends     map[string]bool
	// lastFindingsN is the findings-brief watermark the attempt accounting
	// compares against: a completion is productive when the brief grew.
	lastFindingsN int
	// attempts counts consecutive unproductive goal-directed passes.
	attempts int
	// drainWait overrides strictDrainWait when > 0. Tests only; production
	// leaves it 0 and uses the strictDrainWait constant.
	drainWait time.Duration

	// ---- environment-failure ledger ----
	// envStreak counts consecutive environment-class intent failures
	// campaign-wide; any non-environment completion resets it.
	envStreak int
	// envRetries counts retries per base objective (kind + objective).
	envRetries map[string]int

	// ---- strict infra-failure breaker ----
	// infraStreak counts consecutive environment/provider failures in the
	// strict loop (the legacy loop uses envStreak + handleEnvFailure). Reset
	// by any productive or non-infra completion.
	infraStreak int
	// infraEpoch tags infra-failure batches so one outage that fells a whole
	// batch counts once: a worker copies it at dispatch, accounting bumps it
	// when it counts a failure.
	infraEpoch int
	// lastInfraClass is the class that last advanced infraStreak, so the
	// breaker closes with the right reason (environment vs provider).
	lastInfraClass ErrClass

	// ---- out-of-band poll ledger (Phase 2.1) ----
	// oobCanaries maps each registered canary to the intent whose pass
	// generated it; oobSeen is the per-canary watermark of hits already
	// recorded as facts. Guarded by mu; written by registerOOBCanary (a
	// worker goroutine) and read/written by the poll loop.
	oobCanaries map[string]string
	oobSeen     map[string]int

	// ---- strict chassis attempt correlation ----
	// attemptByIntent maps the legacy queue intent id to the knowledge
	// attempt id so asynchronous sensor observations (OOB callbacks) can be
	// attached to the attempt that produced the canary. Guarded by mu.
	attemptByIntent map[string]string
	// reportedFindings are the finding ids tool-level passes already reported.
	reportedFindings map[string]bool
	// strictTargetAsset is the campaign's target entity in the canonical
	// graph, resolved once at startup so parallel workers can attribute
	// their attempts without re-reading the store. Guarded by mu.
	strictTargetAsset string
	// strictReady closes when the strict planner loop finished its startup
	// recovery (stale attempts + queue reconciliation); the worker pool
	// waits on it so no worker claims work the recovery is about to close.
	strictReady chan struct{}
	// plannerSeq (Phase 2A) is the knowledge-graph watermark the planner
	// has already SEEN: the snapshot seq of the last case file it decided
	// on. The next view's CHANGES SINCE LAST DECISION starts after it. A
	// fresh engine starts at 0, so a resumed campaign's first turn carries
	// the whole recorded history as its delta digest - the safe reset.
	// Guarded by mu.
	plannerSeq int64
	// lastCheckpointFingerprint (Phase 4) dedupes checkpoint writes at
	// safe boundaries: an unchanged fingerprint (same knowledge seq,
	// queue counts and spend) means nothing committed since the previous
	// manifest and the write is skipped. Guarded by mu.
	lastCheckpointFingerprint string
}

// completedOutcome is the worker loop's report of one finished intent, read
// by the planner loop's goal-attempt accounting.
type completedOutcome struct {
	// findings is the campaign total when the pass ended (legacy loop only,
	// where progress is not measured).
	findings int
	kind     string
	state    core.IntentState
	// class is the attempt's failure classification. Set on the strict
	// append; left empty on the legacy append, which keeps the class-blind
	// accounting the legacy loop has always used.
	class ErrClass
	// epoch tags the infra-failure batch this outcome belongs to, so one
	// outage that fells a whole batch is counted once against the breaker.
	epoch int
	// progress (Phase 3A) is the measured productivity of the attempt -
	// what it committed to the canonical graph. Measured=false on the
	// legacy path, which has no knowledge write to measure; those fall
	// back to the findings-brief rule.
	progress attemptProgress
}

// New validates the config and returns an engine without dependencies. It is
// kept for callers that only need the contract (CLI, health checks).
func New(cfg Config) (*Engine, error) {
	e := &Engine{cfg: normalizeConfig(cfg), status: core.TaskQueued}
	e.wake = make(chan struct{}, 1)
	e.done = make(chan struct{})
	e.gate = newDiscoveryGate()
	return e, nil
}

func normalizeConfig(cfg Config) Config {
	if cfg.Workers <= 0 {
		cfg.Workers = 1
	}
	if cfg.IntentTurns <= 0 {
		cfg.IntentTurns = 20
	}
	if cfg.TaskTurns <= 0 {
		cfg.TaskTurns = 200
	}
	if cfg.IntentBudget <= 0 {
		cfg.IntentBudget = 100_000
	}
	if cfg.TaskBudget <= 0 {
		cfg.TaskBudget = 500_000
	}
	if cfg.Lease <= 0 {
		cfg.Lease = 2 * time.Minute
	}
	if cfg.StagnationLimit <= 0 {
		cfg.StagnationLimit = 3
	}
	if cfg.FailureRetries <= 0 {
		cfg.FailureRetries = 2
	}
	if cfg.EnvFailLimit <= 0 {
		cfg.EnvFailLimit = 3
	}
	// GoalAttempts stays as configured: 0 is a legitimate "unlimited".
	return cfg
}

// NewWithDeps builds a runnable engine.
func NewWithDeps(cfg Config, deps Deps) (*Engine, error) {
	e, err := New(cfg)
	if err != nil {
		return nil, err
	}
	if deps.Graph == nil || deps.Planner == nil || len(deps.Workers) == 0 {
		return nil, ErrNotWired
	}
	if deps.Queue == nil {
		deps.Queue = NewMemoryQueue()
	}
	e.deps = deps
	e.wireTodolist()
	return e, nil
}

// Configure wires dependencies into an engine created by New.
func (e *Engine) Configure(deps Deps) error {
	if deps.Graph == nil || deps.Planner == nil || len(deps.Workers) == 0 {
		return ErrNotWired
	}
	if deps.Queue == nil {
		deps.Queue = NewMemoryQueue()
	}
	e.deps = deps
	e.wireTodolist()
	return nil
}

// wireTodolist installs the queue-side half of the todolist gate and makes
// every graph write (which includes a goal proof) also nudge the queue, so a
// worker parked in Claim re-checks the gate the moment a dependency is proved.
func (e *Engine) wireTodolist() {
	if g, ok := e.deps.Queue.(ClaimGateQueue); ok {
		g.SetClaimGate(e.claimGate)
	}
	e.deps.Graph.SetWake(func(string) {
		e.wakePlanner()
		e.signalQueue()
	})
}

func (e *Engine) signalQueue() {
	if s, ok := e.deps.Queue.(SignalingQueue); ok {
		s.Signal()
	}
}

// claimGate is the todolist rule: an intent is claimable only when its own
// goal exists and every dependency of that goal is proved, and every goal in
// its Requires is proved. It fails open on a store error: a transient read
// failure must not strand the queue. The PostgreSQL queue applies the same
// rule in SQL, so offline runs and durable runs agree.
func (e *Engine) claimGate(ctx context.Context, taskID string, in *core.Intent) bool {
	if in == nil {
		return true
	}
	// Mutation lease: a mutating intent is not claimable while another live
	// lease holds its host. Read-only intents are never gated.
	if in.Mutation && in.Host != "" &&
		e.deps.Graph.MutationLeaseHeldByOther(ctx, taskID, in.Host, in.ID) {
		return false
	}
	if in.GoalID == "" && len(in.Requires) == 0 {
		return true
	}
	goals, err := e.deps.Graph.Goals(ctx, taskID)
	if err != nil {
		return true
	}
	if in.GoalID != "" {
		if !hasGoal(goals, in.GoalID) {
			return false
		}
		if len(core.GoalBlockers(goals, in.GoalID)) > 0 {
			return false
		}
	}
	return core.GoalDepsReady(goals, in.Requires)
}

func hasGoal(goals []core.Goal, id string) bool {
	for _, g := range goals {
		if g.ID == id {
			return true
		}
	}
	return false
}

// badGoalRef returns the first referenced goal id that does not exist, or ""
// when every reference resolves. An empty goal id is always allowed.
func badGoalRef(goals []core.Goal, goalID string, requires []string) string {
	if goalID != "" && !hasGoal(goals, goalID) {
		return goalID
	}
	for _, r := range requires {
		if r != "" && !hasGoal(goals, r) {
			return r
		}
	}
	return ""
}

// wakePlanner coalesces all graph/queue writes into one pending wake.
// Level-triggered: the token parks in the channel OR the flag is set, so a
// burst of writes can never lose the last one.
func (e *Engine) wakePlanner() {
	e.mu.Lock()
	if e.completing > 0 {
		e.heldWake = true
		e.mu.Unlock()
		return
	}
	e.pendingWake = true
	e.mu.Unlock()
	select {
	case e.wake <- struct{}{}:
	default:
	}
}

// beginCompletion brackets a strict worker's post-run canonical bookkeeping.
// Every graph write in that window fires wakePlanner; deferring the wake
// keeps the planner from reading a half-committed completion.
func (e *Engine) beginCompletion() {
	e.mu.Lock()
	e.completing++
	e.mu.Unlock()
}

// endCompletion releases the deferred wake once the last in-flight
// completion has committed.
func (e *Engine) endCompletion() {
	e.mu.Lock()
	if e.completing > 0 {
		e.completing--
	}
	deliver := false
	if e.completing == 0 && e.heldWake {
		e.heldWake = false
		e.pendingWake = true
		e.news++
		deliver = true
	}
	e.mu.Unlock()
	if deliver {
		select {
		case e.wake <- struct{}{}:
		default:
		}
	}
}

// workerPoolCeiling returns the effective concurrency ceiling, clamped to the
// real pool size. 0 (unset) and any out-of-range value mean the full pool.
// Caller holds e.mu.
func (e *Engine) workerPoolCeilingLocked() int {
	n := e.workerCeiling
	if n <= 0 || n > e.cfg.Workers {
		return e.cfg.Workers
	}
	return n
}

// tryTakeRunSlot takes a run slot if the pool is below its ceiling, without
// blocking. The check-and-take is atomic under e.mu, so the ceiling is exact
// for the single controller that owns the task. A worker takes a slot only
// once it HOLDS an intent to run (see the caller): taking one before the claim
// would let a worker idle-waiting in Claim hold a slot, and a later, lower
// ceiling could not reclaim it, so more than the ceiling would run when work
// finally arrived.
func (e *Engine) tryTakeRunSlot() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.workersInFlight < e.workerPoolCeilingLocked() {
		e.workersInFlight++
		return true
	}
	return false
}

// parkForSlot blocks until a run slot frees or the ceiling rises (a released
// slot or setWorkerCeiling closes slotWait), the heartbeat fires, or the
// context ends. The caller holds no intent and no slot while parked, so a full
// pool never strands a claim or a lease.
func (e *Engine) parkForSlot(ctx context.Context) {
	e.mu.Lock()
	if e.slotWait == nil {
		e.slotWait = make(chan struct{})
	}
	wait := e.slotWait
	e.mu.Unlock()
	select {
	case <-ctx.Done():
	case <-wait:
	case <-time.After(250 * time.Millisecond):
	}
}

// releaseWorkerSlot gives back a slot taken by tryTakeRunSlot and wakes any
// parked worker. Idempotent-safe against an empty count.
func (e *Engine) releaseWorkerSlot() {
	e.mu.Lock()
	if e.workersInFlight > 0 {
		e.workersInFlight--
	}
	e.wakeSlotWaitersLocked()
	e.mu.Unlock()
}

// setWorkerCeiling records the planner's chosen width. Raising it frees parked
// workers at once; lowering it only takes effect as running intents finish.
// A non-positive value restores the full pool.
func (e *Engine) setWorkerCeiling(n int) {
	e.mu.Lock()
	if n < 0 {
		n = 0
	}
	if n != e.workerCeiling {
		raised := e.workerPoolCeilingLocked()
		e.workerCeiling = n
		if e.workerPoolCeilingLocked() > raised {
			e.wakeSlotWaitersLocked()
		}
	}
	e.mu.Unlock()
}

// wakeSlotWaitersLocked releases every parked worker to re-test the gate.
// Caller holds e.mu.
func (e *Engine) wakeSlotWaitersLocked() {
	if e.slotWait != nil {
		close(e.slotWait)
		e.slotWait = nil
	}
}

// wakeWithNews wakes the planner for something it must not sleep through.
func (e *Engine) wakeWithNews() {
	e.mu.Lock()
	e.news++
	e.mu.Unlock()
	e.wakePlanner()
}

func (e *Engine) newsCount() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.news
}

// strictWorkInFlight reports whether the queue still holds work or a worker
// is inside its completion commit.
func (e *Engine) strictWorkInFlight(ctx context.Context, taskID string) bool {
	if pending, claimed, _ := e.deps.Queue.Counts(ctx, taskID); pending > 0 || claimed > 0 {
		return true
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.completing > 0
}

// takeWake consumes one pending wake, preferring the channel token and
// falling back to the flag. false = nothing pending (the planner may
// sleep).
//
// Consuming the token ALSO clears the flag: both are set by one wakePlanner
// call, and the flag is only the token's lost-write fallback (a burst that
// overflows the cap-1 channel). Leaving it set made every wake decide TWICE -
// the second Decide on an identical view: a wasted full LLM call per wake,
// and with a finish-minded reply a premature drain (both observed in the
// steering test before this fix).
func (e *Engine) takeWake() bool {
	select {
	case <-e.wake:
		e.mu.Lock()
		e.pendingWake = false
		e.mu.Unlock()
		return true
	default:
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.pendingWake {
		e.pendingWake = false
		return true
	}
	return false
}

// Run starts the planner and worker loops for one task and blocks until the
// planner finishes, the deadline expires, or ctx is cancelled.
func (e *Engine) Run(ctx context.Context, task *core.Task) error {
	if len(e.deps.Workers) == 0 || e.deps.Graph == nil || e.deps.Planner == nil {
		return ErrNotWired
	}
	if task == nil {
		return errors.New("orchestrator: nil task")
	}
	e.mu.Lock()
	if e.running {
		e.mu.Unlock()
		return errors.New("orchestrator: engine already running")
	}
	e.task = task
	if task.ID == "" {
		task.ID = graph.NewID()
	}
	if task.BudgetTokens <= 0 {
		task.BudgetTokens = e.cfg.TaskBudget
	}
	if task.BudgetTurns <= 0 {
		task.BudgetTurns = e.cfg.TaskTurns
	}
	if task.WrapUpReserve <= 0 {
		task.WrapUpReserve = e.cfg.WrapUpReserve
	}
	e.status = core.TaskRunning
	e.running = true
	e.mu.Unlock()

	runCtx, cancel := context.WithCancel(ctx)
	if e.cfg.TaskDeadline > 0 {
		var stop context.CancelFunc
		runCtx, stop = context.WithTimeout(runCtx, e.cfg.TaskDeadline)
		defer stop()
	}
	e.mu.Lock()
	e.cancel = cancel
	e.mu.Unlock()

	if err := e.deps.Graph.CreateTask(runCtx, task); err != nil {
		e.running = false
		cancel()
		return err
	}
	if err := e.deps.Graph.SetStatus(runCtx, task.ID, core.TaskRunning, ""); err != nil {
		e.running = false
		cancel()
		return err
	}
	// Resume-safe root node: a relaunched task keeps the root created by the
	// first run instead of stacking a duplicate "Task started" goal card on
	// the Surface for every resume.
	hasRoot := false
	if nodes, nerr := e.deps.Graph.Nodes(runCtx, task.ID); nerr == nil {
		for i := range nodes {
			if nodes[i].Kind == core.NodeGoal && nodes[i].CreatedBy == "engine" && nodes[i].Title == "Task started" {
				hasRoot = true
				break
			}
		}
	}
	if !hasRoot {
		if err := e.deps.Graph.AddNode(runCtx, &core.ExplorationNode{
			TaskID: task.ID, Kind: core.NodeGoal, Title: "Task started",
			Body: task.Goal, Status: "open", CreatedBy: "engine",
		}); err != nil {
			e.running = false
			cancel()
			return err
		}
	}

	// The start wake precedes the loops: sent later, it could cut the
	// planner's first wait short and cost a second decision on the same view.
	e.wakePlanner()
	if e.cfg.Strict {
		// Closed-loop chassis: the planner decides and dispatches; the
		// worker pool claims and runs the dispatched attempts in parallel
		// (the split the planner made executes concurrently), and every
		// attempt completion wakes the planner for its next decision.
		e.strictReady = make(chan struct{})
		for i := 0; i < e.cfg.Workers; i++ {
			go e.strictWorkerLoop(runCtx, fmt.Sprintf("worker-%d", i+1))
		}
		go e.strictPlannerLoop(runCtx)
	} else {
		go e.plannerLoop(runCtx)
		for i := 0; i < e.cfg.Workers; i++ {
			go e.workerLoop(runCtx, fmt.Sprintf("worker-%d", i+1))
		}
	}
	// OOB poll loop (Phase 2.1): registered canaries are polled on a
	// ticker; every fresh hit becomes a fact that wakes the planner.
	if e.deps.OOB != nil {
		go e.oobLoop(runCtx)
	}
	// Egress-denial loop (Phase 2.2): fresh denied dials become per-host
	// facts the planner reads as SSRF leads / refused injections.
	if e.deps.EgressDenials != nil {
		go e.egressLoop(runCtx)
	}
	select {
	case <-e.done:
		e.mu.Lock()
		e.running = false
		e.mu.Unlock()
		return nil
	case <-runCtx.Done():
		reason := core.ReasonOperator
		status := core.TaskCancelled
		if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
			reason = core.ReasonTimeout
			status = core.TaskFailed
		}
		e.finish(reason, status)
		e.mu.Lock()
		e.running = false
		e.mu.Unlock()
		return nil
	}
}

// Stop is the operator killswitch: it cancels both loops and fails closed on
// any in-flight intent.
func (e *Engine) Stop() {
	e.mu.Lock()
	cancel := e.cancel
	e.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// Pause lets the current intent finish, then parks the workers.
func (e *Engine) Pause() {
	e.mu.Lock()
	if e.status != core.TaskRunning {
		e.mu.Unlock()
		return
	}
	e.status = core.TaskPaused
	e.resumed = make(chan struct{})
	taskID := e.task.ID
	e.mu.Unlock()
	_ = e.deps.Graph.SetStatus(context.Background(), taskID, core.TaskPaused, "")
	e.wakePlanner()
}

// Drain stops the planner from creating new intents; the workers finish
// everything already queued and the task then closes cleanly. This is the
// graceful way to retire a task (lifecycle item A10).
func (e *Engine) Drain() {
	e.mu.Lock()
	if e.status != core.TaskRunning {
		e.mu.Unlock()
		return
	}
	e.status = core.TaskDraining
	taskID := e.task.ID
	e.mu.Unlock()
	_ = e.deps.Graph.SetStatus(context.Background(), taskID, core.TaskDraining, "")
	e.wakeWithNews()
}

// Hint injects an operator hint into the RUNNING campaign: it lands in the
// graph as a hint node (the planner's case file renders hints) and wakes the
// planner, so the next decision plans with it. This is the steering wheel
// the mid-run campaign otherwise lacks.
func (e *Engine) Hint(ctx context.Context, text string) error {
	text = strings.TrimSpace(text)
	if text == "" {
		return errors.New("orchestrator: empty hint")
	}
	if e.task == nil {
		return errors.New("orchestrator: no task running")
	}
	if _, err := e.deps.Graph.RecordHint(ctx, e.task.ID, "Operator hint", text, "operator"); err != nil {
		return err
	}
	e.wakeWithNews()
	return nil
}

// EditGoal rewrites the live campaign's goal. The task row, the graph event
// feed and the planner's view all move together; the next planner decision
// plans toward the new goal.
func (e *Engine) EditGoal(ctx context.Context, goal string) error {
	goal = strings.TrimSpace(goal)
	if goal == "" {
		return errors.New("orchestrator: empty goal")
	}
	if e.task == nil {
		return errors.New("orchestrator: no task running")
	}
	if err := e.deps.Graph.SetGoal(ctx, e.task.ID, goal); err != nil {
		return err
	}
	e.mu.Lock()
	e.task.Goal = goal
	e.mu.Unlock()
	e.wakeWithNews()
	return nil
}

// fireOnEvent delivers a campaign event to the runtime's notification hook
// (the console's webhook bridge). Async and best-effort: a slow webhook must
// never park a worker or the planner, and a panicking callback must not kill
// the loop that called it.
func (e *Engine) fireOnEvent(ev *core.TaskEvent) {
	if e.deps.OnEvent == nil || ev == nil {
		return
	}
	go func() {
		defer func() { _ = recover() }()
		e.deps.OnEvent(*ev)
	}()
}

// Resume releases an operator pause: paused workers and the planner wake and
// the campaign continues. The loop guard never pauses the campaign on its
// own - a dead-ended pass completes and the planner re-plans without one.
func (e *Engine) Resume() {
	e.mu.Lock()
	if e.status != core.TaskPaused {
		e.mu.Unlock()
		return
	}
	e.status = core.TaskRunning
	close(e.resumed)
	taskID := e.task.ID
	e.mu.Unlock()
	_ = e.deps.Graph.SetStatus(context.Background(), taskID, core.TaskRunning, "")
	e.wakePlanner()
	e.signalQueue()
}

// pendingLoopPause is the guard's verdict waiting to be applied. It is
// separate from the intent's queue state so the journal lands AFTER the
// worker's Complete: a console reader never sees a dead-end event over a
// still-claimed intent.
type pendingLoopPause struct {
	intentID string
	pause    *LoopPause
}

// queueLoopPause parks the verdict for flushLoopPause (journal + refused
// memory; the dead-end completion itself is the runIntent return).
func (e *Engine) queueLoopPause(intentID string, p *LoopPause) {
	e.mu.Lock()
	e.pendingPauses = append(e.pendingPauses, pendingLoopPause{intentID: intentID, pause: p})
	e.mu.Unlock()
}

// campaignHeld reports whether a NEW pass must not start right now: the
// campaign is operator-paused. A loop-guard dead end never holds - the
// intent completes and the planner re-plans. Drain does not hold either:
// queued work is allowed to finish.
func (e *Engine) campaignHeld() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.status == core.TaskPaused
}

// flushLoopPause applies every parked verdict: remember the refused calls
// and journal one event per verdict (the console reads the journal as a
// list). No hold, no operator wait - the dead end rides to the planner as
// the intent's failed completion.
func (e *Engine) flushLoopPause(ctx context.Context) {
	e.mu.Lock()
	pending := e.pendingPauses
	e.pendingPauses = nil
	if len(pending) == 0 {
		e.mu.Unlock()
		return
	}
	if e.loopSkips == nil {
		e.loopSkips = map[string]*LoopPause{}
	}
	for _, pnd := range pending {
		if p := pnd.pause; p != nil && p.Fingerprint != "" {
			cp := *p
			e.loopSkips[p.Fingerprint] = &cp
		}
	}
	taskID := e.task.ID
	e.mu.Unlock()

	if e.deps.Graph == nil {
		return
	}
	for _, pnd := range pending {
		p := pnd.pause
		ev := &core.TaskEvent{
			TaskID: taskID,
			Kind:   "loop_pause",
			Payload: map[string]any{
				"intent_id":   pnd.intentID,
				"fingerprint": p.Fingerprint,
				"tool":        p.Tool,
				"call":        p.Call,
				"kind":        p.Kind,
				"count":       p.Count,
				"reason":      p.Reason,
			},
		}
		_ = e.deps.Graph.Store().AddEvent(ctx, ev)
		// Informational now: the planner was already woken by the worker
		// loop; the hook carries the dead end to the operator's notes.
		e.fireOnEvent(ev)
	}
}

// Status returns the current lifecycle state.
func (e *Engine) Status() core.TaskStatus {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.status
}

// Spend snapshots the campaign's token ledger: how much the campaign has
// charged and against what budget. This is the ENGINE's spend cap (the run
// form's budget, default 2M) - never the model's context window; the console
// surfaces both numbers so a budget_exhausted close reads as what it is.
func (e *Engine) Spend() (used, budget int64) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.task == nil {
		return 0, 0
	}
	return e.task.TokensUsed, e.task.BudgetTokens
}

// TerminalReason returns why the task stopped (empty while running).
func (e *Engine) TerminalReason() core.TerminalReason {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.terminal
}

// ---- planner loop --------------------------------------------------------

func (e *Engine) plannerLoop(ctx context.Context) {
	// A panic in the planner goroutine would take the whole console process
	// down with it (Go cannot recover another goroutine's panic). Fail the
	// task cleanly and keep the stack in the console log instead.
	defer func() {
		if r := recover(); r != nil {
			log.Printf("orchestrator: planner panic: %v\n%s", r, debug.Stack())
			e.finish(core.ReasonError, core.TaskFailed)
		}
	}()
	for {
		if !e.takeWake() {
			select {
			case <-ctx.Done():
				return
			case <-e.wake:
			}
		}
		if !e.waitIfPaused(ctx) {
			return
		}
		if reason, done := e.budgetExhausted(); done {
			e.finish(reason, core.TaskDone)
			return
		}
		// Draining: no new direction, wait for the queue to empty. Worker
		// completions wake this loop, so no polling is needed. The close
		// reason is the one the planner's finish carried (drainReason),
		// falling back to operator_stopped for operator-initiated drains.
		if e.currentStatus() == core.TaskDraining {
			pending, claimed, _ := e.deps.Queue.Counts(ctx, e.task.ID)
			if pending == 0 && claimed == 0 {
				// Frontier gate after the drain (Phase 3.3): in-flight
				// work is done, so cells still open are the model's to
				// plan or consciously skip. A bounced drain returns the
				// campaign to RUNNING and hands the decision back.
				e.mu.Lock()
				accept := e.drainAccept
				e.mu.Unlock()
				if gate := e.frontierGate(ctx, accept, "drained finish"); !gate {
					e.mu.Lock()
					e.bouncedFinish = e.drainReason
					e.status = core.TaskRunning
					e.mu.Unlock()
					continue
				}
				e.mu.Lock()
				reason := e.drainReason
				e.mu.Unlock()
				if reason == "" {
					reason = core.ReasonOperator
				}
				e.finish(reason, core.TaskDone)
				return
			}
			continue
		}

		view, err := e.planView(ctx)
		if err != nil {
			e.finish(core.ReasonError, core.TaskFailed)
			return
		}
		// Todolist completion is a CODE stop, not a prompt hope - but the
		// FIRST complete wake belongs to the planner: its todolist is
		// proved, yet the TASK GOAL may not be achieved (observed live: the
		// planner decomposed "gain admin access" into a recon goal, proved
		// it from the findings, and the rule closed the run 60ms later -
		// stealing the turn where the model might have followed the
		// embedded-password finding). The FINAL REVIEW view is the
		// planner's one last word: reply finish, or plan the next goal.
		// The rule closes on the SECOND still-complete wake, so a planner
		// that never says finish still cannot spin forever (the original
		// backstop's contract). A planner that wants to keep working adds
		// the next goal on the final review - or before proving the last
		// one.
		if allGoalsProved(view) && view.Pending == 0 && view.Claimed == 0 {
			e.mu.Lock()
			e.completeWakes++
			wakes := e.completeWakes
			e.mu.Unlock()
			if wakes >= 2 {
				e.planTrace(ctx, "plan", map[string]any{"action": "finish", "reason": "todolist complete"})
				e.finish(core.ReasonGoalProved, core.TaskDone)
				return
			}
			// First complete wake: the planner decides, informed. The
			// self-scheduled wake guarantees the second check runs even
			// when the decision is a noop (a noop produces no graph write,
			// so nothing else would ever wake the planner again): the
			// token is consumed on the next pass, which either sees new
			// work (the counter resets) or still-completion (the rule
			// closes).
			view.FinalReview = true
			e.wakePlanner()
			e.planTrace(ctx, "plan", map[string]any{
				"action": "final_review", "reason": "todolist complete - the planner gets the last word",
			})
		} else {
			e.mu.Lock()
			e.completeWakes = 0
			e.mu.Unlock()
		}
		// Goal-attempt stop (the budget-guard twin for unreachable goals):
		// when the goal-directed passes keep completing without a single new
		// finding - "gain admin access" the target will never grant - the
		// campaign closes at the attempt limit instead of riding to the
		// token floor. Checked BEFORE Decide so a planner that never says
		// finish cannot queue past it. Progress of any kind resets the
		// count, so this never stops a campaign that is still learning.
		// Time box (P12): checked at the same point - outside the schedule
		// the campaign PARKS (bounded wait, the loop re-evaluates), past the
		// hard stop it closes with reason budget (the honest box-closed).
		if wait, done, reason := e.timeBoxCheck(time.Now()); done {
			e.planTrace(ctx, "plan", map[string]any{
				"action": "finish", "reason": reason,
			})
			e.finish(core.ReasonBudget, core.TaskDone)
			return
		} else if wait > 0 {
			e.planTrace(ctx, "plan", map[string]any{
				"action": "wait", "reason": "outside the time-box schedule",
				"wait_seconds": int(wait.Seconds()),
			})
			select {
			case <-time.After(wait):
			case <-ctx.Done():
				return
			case <-e.done:
				return
			case <-e.wake:
				// A wake inside the off-window (operator steer, OOB) still
				// gets a planner turn - the box re-evaluates.
			}
			continue
		}
		// Time box stop-on-severity (P12): the first finding at or above
		// the configured severity closes the campaign - "stop at first
		// critical" is a run mode, not an aspiration.
		if hit := e.stopOnSeverityHit(view); hit != "" {
			e.planTrace(ctx, "plan", map[string]any{
				"action": "finish", "reason": "stop_on_severity", "finding": hit,
			})
			e.finish(core.ReasonModelFinish, core.TaskDone)
			return
		}
		if e.goalAttemptsExhausted() {
			e.planTrace(ctx, "plan", map[string]any{
				"action": "finish", "reason": "goal blocked",
				"attempts": e.attempts, "limit": e.cfg.GoalAttempts,
			})
			e.finish(core.ReasonGoalBlocked, core.TaskDone)
			return
		}
		decision, err := e.deps.Planner.Decide(ctx, view)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			_ = e.deps.Graph.SetStatus(ctx, view.Task.ID, core.TaskFailed, core.ReasonError)
			e.finish(core.ReasonError, core.TaskFailed)
			return
		}
		e.charge(0, 1)
		e.markPlannerSeq(view)

		// Trace every planner decision: the traces panel is the only
		// window into WHY the campaign did what it did (added an intent,
		// noop'd, finished) - without this a failing planner is invisible.
		decisionPayload := map[string]any{
			"action":      string(decision.Kind),
			"stagnant":    e.stagnant,
			"intents":     len(view.Intents),
			"tokens_left": view.TokensLeft,
		}
		if decision.ServedModel != "" {
			// C8: WHICH model read this case file - rotation is a
			// correctness risk only while it is invisible.
			decisionPayload["model"] = decision.ServedModel
		}
		if decision.CaseFileHash != "" {
			// C9: the reproducibility anchor - the same case file must
			// reconstruct the same decision.
			decisionPayload["casefile_hash"] = decision.CaseFileHash
		}
		if view.Prompt != nil {
			decisionPayload["prompt_chars"] = view.Prompt.Chars
			decisionPayload["prompt_est_tokens"] = view.Prompt.EstTokens
		}
		if decision.Intent != nil {
			decisionPayload["objective"] = decision.Intent.Objective
		}
		if len(decision.Intents) > 0 {
			objectives := make([]string, 0, len(decision.Intents))
			for _, cand := range decision.Intents {
				if cand != nil {
					objectives = append(objectives, cand.Objective)
				}
			}
			decisionPayload["objectives"] = objectives
		}
		if decision.Hint != "" {
			decisionPayload["hint"] = decision.Hint
		}
		if decision.Reason != "" {
			decisionPayload["reason"] = string(decision.Reason)
		}
		e.planTrace(ctx, "plan", decisionPayload)

		switch decision.Kind {
		case DecisionAddGoal:
			if e.bouncedFinish != "" {
				// The model responded to the bounce with a plan: the
				// bounced finish is superseded.
				e.mu.Lock()
				e.bouncedFinish = ""
				e.mu.Unlock()
			}
			if decision.Goal == nil || strings.TrimSpace(decision.Goal.Title) == "" {
				// A REJECTED decision: the planner proposed something
				// invalid. Unlike a noop (a legitimate wait - the
				// event-driven contract sleeps until a write), a rejection
				// is planner malfunction: re-ask immediately so consecutive
				// rejections reach the stagnation limit instead of parking
				// the campaign with no wake coming.
				e.noteStagnation(ctx)
				e.wakePlanner()
				continue
			}
			decision.Goal.TaskID = view.Task.ID
			if err := e.addGoal(ctx, decision.Goal); err != nil {
				e.finish(core.ReasonError, core.TaskFailed)
				return
			}
			e.stagnant = 0

		case DecisionAddIntent:
			// Batched decisions queue several intents per wake; a single
			// Intent (one-at-a-time callers) is a batch of one. Each
			// candidate passes the guardrails alone - one bad
			// reference must not sink its batch.
			batch := decision.Intents
			if len(batch) == 0 && decision.Intent != nil {
				batch = []*core.Intent{decision.Intent}
			}
			added := 0
			malformed := 0
			for _, cand := range batch {
				if cand == nil || strings.TrimSpace(cand.Objective) == "" {
					malformed++
					continue
				}
				// Todolist integrity: the planner may reference only goals
				// that exist. An intent hung off an unknown (or invented)
				// goal id would sit unclaimable forever with no visible
				// cause, so the candidate is rejected and traced instead.
				if bad := badGoalRef(view.Goals, cand.GoalID, cand.Requires); bad != "" {
					e.planTrace(ctx, "plan", map[string]any{
						"action": "reject_intent", "reason": "unknown goal",
						"goal_id": bad, "objective": cand.Objective,
					})
					malformed++
					continue
				}
				if !e.gate.allow(view.Task.ID, cand.Objective, cand.Approach) {
					// A duplicate objective+approach is NOT a malfunction:
					// the intent exists (pending, claimed, or finished) and
					// the planner should wait for progress, not be re-asked
					// in a spin. A re-planned approach passes on purpose -
					// the dead-end replan depends on it.
					continue
				}
				if err := e.addIntent(ctx, view, cand); err != nil {
					e.finish(core.ReasonError, core.TaskFailed)
					return
				}
				added++
			}
			if added > 0 {
				e.stagnant = 0
				// Like add_goal: the model answered the bounce with a plan,
				// so a later noop must not close on the superseded finish.
				e.mu.Lock()
				e.bouncedFinish = ""
				e.finishBounced = false
				e.mu.Unlock()
			} else if malformed > 0 {
				// Malformed candidates (empty objectives, invented goals):
				// planner malfunction, not a wait. Re-ask immediately (see
				// DecisionAddGoal) so consecutive malformations reach the
				// stagnation limit instead of parking the run.
				e.noteStagnation(ctx)
				e.wakePlanner()
			} else {
				e.noteStagnation(ctx)
			}

		case DecisionProveGoal:
			if decision.GoalID == "" {
				// A rejected decision: re-ask immediately (see
				// DecisionAddGoal).
				e.noteStagnation(ctx)
				e.wakePlanner()
				continue
			}
			if err := e.deps.Graph.ProveGoal(ctx, view.Task.ID, decision.GoalID); err != nil {
				e.finish(core.ReasonError, core.TaskFailed)
				return
			}
			// Dependents of this goal just became claimable; wake the
			// workers waiting on the gate.
			e.signalQueue()
			// A proved goal is progress by definition: the attempt ledger
			// starts over.
			e.mu.Lock()
			e.attempts = 0
			e.mu.Unlock()
			e.stagnant = 0

		case DecisionRequestHint:
			if strings.TrimSpace(decision.Hint) != "" {
				_, _ = e.deps.Graph.RecordHint(ctx, view.Task.ID, "Planner hint", decision.Hint, "planner")
			}
			e.stagnant = 0

		case DecisionKillWork:
			// Phase 4.6: retire a wedged RUNNING pass. The kill is judged
			// by code: only a pass that is actually running cancels - a
			// kill of an idle/unknown id is refused and the planner
			// re-decides (the stagnation guard bounds the loop).
			if e.plannerKill(ctx, view.Task.ID, decision.KillIntentID) {
				e.stagnant = 0
			} else {
				e.noteStagnation(ctx)
			}

		case DecisionSteer:
			// Mid-run control: the course-correction lands in the running
			// pass's inbox; the pass reads it at its next step boundary.
			if id := strings.TrimSpace(decision.SteerIntentID); id != "" && e.deps.Steers != nil {
				e.deps.Steers.Push(id, decision.SteerMessage)
				e.stagnant = 0
				_ = e.appendTrace(ctx, &core.Intent{ID: id, TaskID: view.Task.ID}, 0, "planner",
					"steer_work", "", map[string]any{"intent_id": id, "message": decision.SteerMessage})
			} else {
				e.noteStagnation(ctx)
			}

		case DecisionDropIntent:
			// Phase 4.6: retract QUEUED work the planner no longer wants.
			// The planner validated the intent against its view; the drop
			// is re-judged here for the pending→claimed race only. The
			// dropped intent's node is marked so the Surface shows the
			// retracted work, and its frontier cell stays open (dropped
			// work is not covered work).
			id := strings.TrimSpace(decision.DropIntentID)
			if id == "" {
				e.noteStagnation(ctx)
				break
			}
			dropped, refusal := e.dropIntent(ctx, view.Task.ID, id)
			switch {
			case dropped:
				e.stagnant = 0
			case refusal != "":
				// Rare race (pending→claimed between Decide and Drop):
				// trace it and let the planner re-decide on fresh state.
				e.planTrace(ctx, "drop_refused", map[string]any{
					"intent_id": id, "reason": refusal,
				})
				e.noteStagnation(ctx)
				e.wakePlanner()
			default:
				e.noteStagnation(ctx)
			}

		case DecisionFinish:
			reason := decision.Reason
			if reason == "" {
				reason = core.ReasonGoalProved
			}
			// Work still queued or running: drain it first - finishing now
			// would silently discard the very intents the planner queued.
			// The frontier gate re-checks after the drain (in-flight work
			// may cover the cells); whether the draining finish carried
			// accept rides along as drainAccept.
			if pending, claimed, _ := e.deps.Queue.Counts(ctx, view.Task.ID); pending > 0 || claimed > 0 {
				e.mu.Lock()
				e.drainReason = reason
				e.drainAccept = decision.FrontierAccept
				e.mu.Unlock()
				e.Drain()
				continue
			}
			// Frontier gate (Phase 3.3), queue empty: a finish with open
			// UNWAIVED cells is bounced with the cells listed - feedback,
			// never a veto. The model plans them, or repeats the finish
			// with accept. Termination stays guaranteed: after
			// frontierMaxBounces repeated rejections the next finish
			// stands, recorded as accepted-after-repeated-rejection; a
			// model that responds by covering cells resets the count; and
			// an unanswered bounce closes with the bounced finish.
			if !e.frontierGate(ctx, decision.FrontierAccept, "planner finish") {
				e.mu.Lock()
				e.bouncedFinish = reason
				e.mu.Unlock()
				continue // bounced: the next wake re-decides with the banner
			}
			e.mu.Lock()
			e.finishBounced = false
			e.bouncedFinish = ""
			e.mu.Unlock()
			e.finish(reason, core.TaskDone)
			return

		default:
			e.noteStagnation(ctx)
		}

		// Re-check budgets after every decision: a Noop produces no graph
		// write, so without this the planner could idle past its own
		// turns/token budget waiting for a wake that never comes.
		if reason, done := e.budgetExhausted(); done {
			e.finish(reason, core.TaskDone)
			return
		}

		// Stale-view liveness (v2-runtime fix): a Noop decided on a STALE
		// snapshot (an intent completed while the planner was mid-decision
		// - its wake lands inside the decision and the state moves under
		// the view) must not put the engine to sleep: re-Decide on fresh
		// state when the queue's intent signature differs from the view
		// the Noop was based on. When the signature matches, the state is
		// genuinely static and the engine sleeps - external graph writes
		// (console facts, pins) wake it, which is the event-driven
		// contract. Without the signature check the engine starves:
		// planner asleep, worker blocked in Claim, nothing pending.
		if decision.Kind == DecisionNoop {
			if pending, claimed, _ := e.deps.Queue.Counts(ctx, e.task.ID); pending == 0 && claimed == 0 {
				// An unanswered frontier bounce (Phase 3.3): the model was
				// asked to plan the open cells or repeat its finish, and
				// noop-ed instead. Termination may not depend on the model
				// answering feedback: close with the finish it DID make,
				// recorded. (With work in flight the noop is legitimate
				// waiting - the gate re-fires after the drain.)
				e.mu.Lock()
				bounced := e.bouncedFinish
				e.mu.Unlock()
				if bounced != "" {
					e.mu.Lock()
					e.bouncedFinish = ""
					e.finishBounced = false
					e.mu.Unlock()
					e.planTrace(ctx, "plan", map[string]any{
						"action": "finish", "reason": string(bounced),
						"note": "frontier bounce went unanswered - the bounced finish closes the campaign, recorded",
					})
					e.finish(bounced, core.TaskDone)
					return
				}
				fresh, ferr := e.deps.Queue.Pending(ctx, e.task.ID)
				if ferr == nil && intentSignature(fresh) != intentSignature(view.Intents) {
					continue // the view was stale: decide again on fresh state
				}
			}
		}
	}
}

// allGoalsProved reports whether the planner's todolist has at least one
// goal and every one of them is proved. The root "Task started" node is an
// exploration node, not a plan goal, so it never counts here.
func allGoalsProved(view *PlanView) bool {
	goals := planGoals(view)
	if len(goals) == 0 {
		return false
	}
	for _, g := range goals {
		if g.Status != core.GoalProved {
			return false
		}
	}
	return true
}

// intentSignature is a comparable summary of the intent set's kinds and
// states - the staleness test for the planner's Noop liveness check.
func intentSignature(intents []core.Intent) string {
	parts := make([]string, 0, len(intents))
	for _, in := range intents {
		parts = append(parts, kindOf(in)+":"+string(in.State))
	}
	sort.Strings(parts)
	return strings.Join(parts, "|")
}

func (e *Engine) addGoal(ctx context.Context, goal *core.Goal) error {
	if goal.ID == "" {
		goal.ID = graph.NewID()
	}
	if err := e.deps.Graph.AddGoal(ctx, goal); err != nil {
		return err
	}
	// Mirror the goal into the exploration graph so intents can spawn from
	// it and the console can render one connected story.
	return e.deps.Graph.AddNode(ctx, &core.ExplorationNode{
		ID: goal.ID, TaskID: goal.TaskID, Kind: core.NodeGoal,
		Title: goal.Title, Body: goal.Body, Status: string(goal.Status), CreatedBy: "planner",
	})
}

func (e *Engine) addIntent(ctx context.Context, view *PlanView, in *core.Intent) error {
	in.TaskID = view.Task.ID
	if in.ID == "" {
		in.ID = graph.NewID()
	}
	if in.MaxTurns <= 0 {
		in.MaxTurns = e.cfg.IntentTurns
	}
	if in.BudgetTokens <= 0 {
		in.BudgetTokens = e.cfg.IntentBudget
	}
	if in.State == "" {
		in.State = core.IntentPending
	}
	in.Host = normalizeHost(in.Host)
	if in.Mutation && in.Host == "" {
		if view != nil && view.Overview != nil && view.Overview.Task != nil {
			in.Host = hostOfTarget(view.Overview.Task.Target)
		}
		if in.Host == "" && e.task != nil {
			in.Host = hostOfTarget(e.task.Target)
		}
	}
	if err := e.deps.Graph.AddNode(ctx, &core.ExplorationNode{
		ID: in.ID, TaskID: in.TaskID, Kind: core.NodeIntent,
		Title: in.Objective, Body: in.Approach,
		Status: string(core.IntentPending), CreatedBy: "planner",
	}); err != nil {
		return err
	}
	if in.GoalID != "" {
		_ = e.deps.Graph.AddEdge(ctx, &core.ExplorationEdge{
			TaskID: in.TaskID, Src: in.GoalID, Dst: in.ID, Edge: core.EdgeSpawns,
		})
	}
	// The intent is a commitment: it registers a coverage cell (idempotent
	// per kind+objective) that auto-closes with the intent's outcome.
	e.deps.Coverage.RegisterForIntent(in)
	// And its target-shaped frontier cell (Phase 3.3): host × mechanism ×
	// objective, closed only by evidence.
	e.seedFrontier(in)
	// The queue row first: the hypothesis ledger's intent_id references
	// engine.intents (Postgres FK) - recording the hypothesis before the
	// intent row exists violated the constraint on every durable campaign.
	if err := e.deps.Queue.Add(ctx, in); err != nil {
		return err
	}
	// Hypothesis ledger (Phase 4.1): the intent's declared claim lands as
	// an open ledger entry linked to this intent; completion settles it.
	e.recordHypothesis(ctx, in)
	return nil
}

func (e *Engine) noteStagnation(ctx context.Context) {
	// A pass in flight or claimable work is progress: planner noops decided
	// while workers run must not accumulate toward the stall limit, or three
	// wakes during one long tool call would cancel a live campaign.
	if e.workInFlight(ctx) {
		e.stagnant = 0
		return
	}
	e.stagnant++
	if e.cfg.StagnationLimit > 0 && e.stagnant >= e.cfg.StagnationLimit {
		e.finish(core.ReasonNoIntents, core.TaskDone)
	}
}

// guardQueryTimeout bounds the queue reads behind the planner loop's guards.
const guardQueryTimeout = 10 * time.Second

// workInFlight reports whether the queue has claimed work or claimable
// pending work. Blocked intents do not count: they need a planner decision
// (a goal proved, a dependency added), and noop-ing past them forever is
// exactly the stall the stagnation limit exists to end.
func (e *Engine) workInFlight(ctx context.Context) bool {
	// Bounded: this is the stall guard, so it must not stall on the queue. A
	// timeout reads as work in flight, like any other read error.
	ctx, cancel := context.WithTimeout(ctx, guardQueryTimeout)
	defer cancel()
	_, claimed, _ := e.deps.Queue.Counts(ctx, e.task.ID)
	if claimed > 0 {
		return true
	}
	intents, err := e.deps.Queue.Pending(ctx, e.task.ID)
	if err != nil {
		return true // fail open: never cancel live work on a read error
	}
	for i := range intents {
		if intents[i].State == core.IntentPending && !intents[i].Blocked {
			return true
		}
	}
	return false
}

// ---- worker loop ---------------------------------------------------------

func (e *Engine) workerLoop(ctx context.Context, owner string) {
	// Same guard as the planner: one worker's panic must fail the task, not
	// kill the console.
	defer func() {
		if r := recover(); r != nil {
			log.Printf("orchestrator: %s panic: %v\n%s", owner, r, debug.Stack())
			e.finish(core.ReasonError, core.TaskFailed)
		}
	}()
	claimFailures := 0
	for {
		if !e.waitIfPaused(ctx) {
			return
		}
		in, err := e.deps.Queue.Claim(ctx, e.task.ID, owner, e.cfg.Lease)
		if err != nil {
			if !retryClaim(ctx, owner, err, claimFailures) {
				return
			}
			claimFailures++
			continue
		}
		claimFailures = 0
		if e.campaignHeld() {
			// The operator paused the campaign while this claim raced the
			// pause landing. Never run the pass. Release is conditional on
			// the claim still being live, so an already-closed intent can
			// never be resurrected; the loop then parks in waitIfPaused
			// until Resume.
			_ = e.deps.Queue.Release(ctx, in.ID, owner)
			e.forgetKill(in.ID) // a kill that raced the handback must not kill the re-claim
			continue
		}
		// A mutating intent acquires its host's mutation lease before it
		// runs. If another live lease holds the host (raced past the claim
		// gate), return the intent to pending and let the gate re-evaluate
		// once the lease is released or expires.
		if in.Mutation && !e.acquireMutationLease(ctx, in, owner) {
			_ = e.deps.Queue.Release(ctx, in.ID, owner)
			e.forgetKill(in.ID)
			continue
		}
		state, summary := e.runIntent(ctx, owner, in)
		// Classify BEFORE the summary lands in the queue: the class rides
		// the summary ("[environment] exploiter error: ...") into the queue,
		// the traces, the case file and the journal, so a docker outage and
		// a 403 never read the same again.
		class := classifyFailure(state, summary)
		if class != "" {
			summary = stampClass(class, summary)
		}
		// Count before Complete: from then on the next pass may run, and its
		// findings are not this one's.
		findings := 0
		if e.deps.FindingsForPlanner != nil {
			findings = len(e.deps.FindingsForPlanner(ctx, e.task.ID))
		}
		if err := e.deps.Queue.Complete(ctx, in.ID, owner, state, summary); err != nil {
			if errors.Is(err, ErrLeaseLost) {
				// Our lease was reaped and (possibly) re-claimed: the intent
				// now belongs to another worker (or is pending again). Never
				// overwrite its outcome or account this stale pass. The
				// owner-scoped release cannot drop the new holder's lease.
				e.releaseMutationLease(ctx, in, owner)
				continue
			}
		}
		e.releaseMutationLease(ctx, in, owner)
		// The exploration node's status is the Surface's Work lane: a stale
		// "pending" on a finished intent reads as work in progress forever.
		_ = e.deps.Graph.UpdateNodeStatus(ctx, e.task.ID, in.ID, string(state))
		if state == core.IntentDone {
			_ = e.deps.Graph.SetStatus(ctx, e.task.ID, core.TaskRunning, "")
		}
		// Auto-checkpoint (Phase 3.4): an intent that ended WITHOUT a real
		// finish hands its stop reason + last calls to the next pass as an
		// engine-authored fact (workers cannot imitate the subtyping).
		// RecordFact wakes the planner, so the checkpoint feeds the very
		// next re-plan.
		e.checkpointIntent(ctx, in, state, summary)
		// Hypothesis settlement (Phase 4.1): the intent's declared claim
		// is settled by the pass's outcome - done without a finding
		// refutes it, done with findings supports it, errors stay open.
		e.settleHypothesis(ctx, in, state, summary)
		// The planner loop's goal-attempt accounting consumes this on its
		// next wake (it is the only observer that already runs after every
		// completion). Legacy loop: no knowledge write to measure - the
		// findings-brief fallback carries productivity.
		e.mu.Lock()
		e.lastOutcomes = append(e.lastOutcomes, completedOutcome{kind: kindOf(*in), state: state, findings: findings})
		e.mu.Unlock()
		// Environment failures retry (bounded) and count toward the campaign
		// circuit breaker; every other completion resets the streak. Both
		// run before the wake so the planner sees the retry queued.
		if class == ErrClassEnvironment {
			e.handleEnvFailure(ctx, in, summary)
		} else if class != "" {
			e.mu.Lock()
			e.envStreak = 0
			e.mu.Unlock()
		}
		e.flushLoopPause(ctx) // the journal lands after the queue state, never before it
		e.wakePlanner()
	}
}

// handleEnvFailure reacts to an environment-class intent failure: re-queue a
// bounded retry of the same objective, and count the streak toward the
// campaign circuit breaker. An execution-layer failure is not the campaign's
// fault - but an unbounded retry ladder against a dead docker daemon burns
// exactly the tokens the goal-attempt stop exists to save, so both the
// per-objective retries and the campaign streak are capped.
func (e *Engine) handleEnvFailure(ctx context.Context, in *core.Intent, summary string) {
	e.mu.Lock()
	if e.envRetries == nil {
		e.envRetries = map[string]int{}
	}
	key := kindOf(*in) + "|" + retryBaseObjective(objectiveText(*in))
	e.envRetries[key]++
	e.envStreak++
	retries := e.envRetries[key]
	streak := e.envStreak
	e.mu.Unlock()

	if streak >= e.cfg.EnvFailLimit {
		log.Printf("orchestrator: environment-failure circuit breaker tripped (%d consecutive): %s", streak, truncateStr(summary, 200))
		e.planTrace(ctx, "plan", map[string]any{
			"action": "finish", "reason": "environment failures", "streak": streak,
		})
		e.finish(core.ReasonEnvironment, core.TaskFailed)
		return
	}
	if retries > e.cfg.FailureRetries {
		_ = e.appendTrace(ctx, in, 0, "engine", "retry_gave_up", "", map[string]any{
			"retries": retries - 1, "summary": truncateStr(summary, 200),
		})
		return
	}
	// Retry the same objective: the clone keeps the kind (dispatch routes it
	// to the same worker) and its goal wiring, gets fresh spend, and is
	// discoverable in the queue by its annotated objective.
	clone := *in
	clone.ID = ""
	clone.State = core.IntentPending
	clone.LeaseOwner = ""
	clone.LeaseUntil = time.Time{}
	clone.StartedAt = time.Time{}
	clone.FinishedAt = time.Time{}
	clone.TokensUsed = 0
	clone.TurnsUsed = 0
	clone.ResultSummary = ""
	clone.CreatedAt = time.Time{}
	clone.Objective = IntentObjective(kindOf(*in), fmt.Sprintf("%s (retry %d/%d)",
		retryBaseObjective(objectiveText(*in)), retries, e.cfg.FailureRetries))
	// The queue needs a task view only for the task id; addIntent mirrors the
	// clone into the exploration graph and the coverage ledger like any
	// planner-added intent, so the console sees the retry too.
	view := &PlanView{Overview: &graph.Overview{Task: &core.Task{ID: in.TaskID}}}
	if err := e.addIntent(ctx, view, &clone); err != nil {
		// The retry is best-effort: the original failure is already recorded
		// and the next planner wake re-plans regardless.
		return
	}
	_ = e.appendTrace(ctx, in, 0, "engine", "intent_retry", "", map[string]any{
		"clone_objective": clone.Objective,
		"retry":           retries,
		"limit":           e.cfg.FailureRetries,
		"summary":         truncateStr(summary, 200),
	})
}

// goalAttemptsExhausted consumes the worker loop's last completed outcomes
// and updates the unproductive-attempt ledger. true = the campaign has hit
// its attempt limit and must close (reason goal_blocked). A STOP GUARD
// ONLY: it never selects the next goal or approach - the model sees the
// countdown and finishes on its own terms first.
//
// Phase 3A - the progress-vector rule: an attempt is productive when it
// committed anything the campaign did not already know (new findings, new
// immutable evidence, a valid test, a settled hypothesis). Measured
// outcomes (the strict chassis) carry their own progress; unmeasured ones
// (the legacy loop) fall back to the findings-brief rule, and with no
// findings source wired the engine cannot tell progress from churn, so -
// like every other guard here - it fails open: no accounting, no stop.
func (e *Engine) goalAttemptsExhausted() bool {
	e.accountOutcomes()
	return e.goalBlocked()
}

// goalBlocked reports whether the unproductive-attempt streak has reached the
// limit. A pure read: accountOutcomes owns the ledger, so the strict loop can
// account once, then test this and the infra breaker separately.
func (e *Engine) goalBlocked() bool {
	if e.cfg.GoalAttempts <= 0 {
		return false
	}
	e.mu.Lock()
	attempts := e.attempts
	e.mu.Unlock()
	if attempts < e.cfg.GoalAttempts {
		return false
	}
	log.Printf("orchestrator: goal blocked after %d unproductive goal-directed passes (no learning)", attempts)
	return true
}

// accountOutcomes consumes the worker loop's completed outcomes and updates
// the unproductive-attempt streak and the strict infra-failure breaker. It
// runs on every planner turn, even when GoalAttempts is 0, so the breaker is
// never blind.
//
// Class-aware: an environment/provider failure is the execution
// layer's fault, not a verdict on the target. It is NEUTRAL for the goal
// streak and instead feeds the infra breaker - once per dispatch epoch, so
// one outage that fells a whole batch is not counted several times. The
// legacy append leaves class empty, so this path is inert there.
func (e *Engine) accountOutcomes() {
	e.mu.Lock()
	outs := e.lastOutcomes
	e.lastOutcomes = nil
	e.mu.Unlock()

	for _, out := range outs {
		if out.kind == "" || (out.state != core.IntentDone && out.state != core.IntentFailed) {
			continue
		}
		productive := false
		if out.progress.Measured {
			productive = out.progress.productive()
		} else {
			// Legacy fallback: the findings brief. Without a findings
			// source the engine cannot measure - fail open.
			if e.deps.FindingsForPlanner == nil {
				continue
			}
			productive = out.findings > e.lastFindingsN
			e.lastFindingsN = max(e.lastFindingsN, out.findings)
		}
		infra := infraFailure(knowledgeFailure(out.class))
		e.mu.Lock()
		switch {
		case productive:
			// Progress resets both ledgers, even if the model later died:
			// the pass still committed something the campaign did not know.
			e.attempts = 0
			e.infraStreak = 0
		case infra:
			// Not the target's verdict. Neutral for the goal streak; count it
			// against the infra breaker only once per dispatch epoch.
			if out.epoch == e.infraEpoch {
				e.infraStreak++
				e.infraEpoch++
				e.lastInfraClass = out.class
			}
		case out.kind == IntentKindExploit || out.kind == IntentKindAudit:
			// An unproductive goal-directed pass burns budget without
			// learning; a non-infra completion also breaks an infra run.
			e.attempts++
			e.infraStreak = 0
		default:
			// Recon/untyped unproductive: neutral for the goal streak, but
			// still a non-infra completion, so it clears the infra streak.
			e.infraStreak = 0
		}
		e.mu.Unlock()
	}
}

// infraBreakerTripped reports whether consecutive environment/provider
// failures have reached EnvFailLimit in the strict loop, with the terminal
// reason and status to close on. Environment closes TaskFailed/environment;
// provider closes TaskFailed/error - the model layer failed, not the target.
func (e *Engine) infraBreakerTripped() (core.TerminalReason, core.TaskStatus, ErrClass, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.cfg.EnvFailLimit <= 0 || e.infraStreak < e.cfg.EnvFailLimit {
		return "", "", "", false
	}
	if e.lastInfraClass == ErrClassProvider {
		return core.ReasonError, core.TaskFailed, ErrClassProvider, true
	}
	return core.ReasonEnvironment, core.TaskFailed, ErrClassEnvironment, true
}

// noteGoalProof records that the planner proved a goal: proof is the
// strongest productivity there is, and the goal_blocked streak must not
// close a campaign whose goals are landing (Phase 3A).
func (e *Engine) noteGoalProof() {
	e.mu.Lock()
	e.attempts = 0
	e.mu.Unlock()
}

func (e *Engine) runIntent(ctx context.Context, owner string, in *core.Intent) (core.IntentState, string) {
	// Per-intent pass control (Phase 4.6): the pass runs on its own
	// cancelable context so kill_work can unwind a wedged call without
	// touching the campaign. The kill marker converts the unwind into a
	// FAILED completion (never a re-queue); the marker is dropped at
	// completion so a retried intent id starts clean.
	passCtx, unregister := e.registerIntentPass(ctx, in.ID)
	defer unregister()
	defer e.forgetKill(in.ID)
	spend := &passRun{intentID: in.ID}
	passCtx = context.WithValue(passCtx, passRunKey{}, spend)
	tokensLeft := e.passTokensLeft(in, spend)
	defer e.settlePass(ctx, owner, in, spend)
	step := 0
	for in.TurnsUsed < in.MaxTurns {
		if ctx.Err() != nil {
			return core.IntentPending, "cancelled"
		}
		if e.wasKilled(in.ID) {
			return core.IntentFailed, killSummary("")
		}
		if e.intentBudgetExhausted(in) {
			return core.IntentDone, "intent budget exhausted"
		}
		work, err := e.workView(passCtx, in, step)
		if err != nil {
			return core.IntentFailed, err.Error()
		}
		work.TokensLeft = tokensLeft
		action, err := e.deps.Workers[step%len(e.deps.Workers)].Act(passCtx, work)
		if err != nil {
			_ = e.appendTrace(ctx, in, step, owner, "error", "", map[string]any{"error": err.Error()})
			if e.wasKilled(in.ID) {
				return core.IntentFailed, killSummary("")
			}
			if ctx.Err() != nil {
				// Cancelled mid-turn: leave the intent reclaimable.
				return core.IntentPending, "cancelled"
			}
			return core.IntentFailed, err.Error()
		}
		if e.wasKilled(in.ID) {
			return core.IntentFailed, killSummary("")
		}
		if ctx.Err() != nil {
			// Stopped mid-pass: the turn is not used up, so the pass can
			// continue after a restart. settlePass records its tokens.
			return core.IntentPending, "cancelled"
		}
		in.TurnsUsed++
		step++
		// Metered calls are already charged to the task; only what the worker
		// spent beyond them is new.
		metered := spend.take()
		unmetered := max(0, action.Tokens-metered)
		turnTokens := metered + unmetered
		e.charge(unmetered, 0)

		switch action.Kind {
		case ActionFinish:
			e.persistProgress(ctx, owner, in, turnTokens)
			summary := action.Summary
			if summary == "" {
				summary = "finished"
			}
			in.Incomplete = action.Incomplete
			if in.Incomplete == "" {
				e.deps.Coverage.CloseForIntent(in, summary)
			}
			// Frontier (Phase 3.3): a finished pass is evidence its cell
			// was worked ONLY when the pass reported something - a real
			// summary is the outcome line. The default "finished" (a pass
			// that said nothing) is not evidence, and a failed pass below
			// keeps its cell open: coverage needs proof, not attempts.
			if action.Summary != "" && in.Incomplete == "" {
				e.coverFrontier(in, summary)
			}
			// Worker extend (Phase 5.3): the pass requested ONE bounded
			// follow-up with a concrete next step. The grant is judged by
			// code - at most one extension per objective chain - and the
			// follow-up is its own intent (journaled, seeded, planned like
			// any other). The deliberate 1-turn delegation stays default.
			// In the closed-loop chassis a worker may not create its own
			// follow-up work: the result goes back to the planner, which
			// decides whether a follow-up attempt is warranted. The legacy
			// concurrent engine keeps the old extension path.
			if !e.cfg.Strict && action.Extend != nil && strings.TrimSpace(action.Extend.NextStep) != "" {
				e.grantExtend(ctx, in, owner, action.Extend.NextStep)
			}
			_ = e.appendTrace(ctx, in, step, owner, "finish", "", map[string]any{"summary": summary})
			return core.IntentDone, summary

		case ActionPause:
			// Loop guard: the pass stopped making progress. The intent
			// completes as a FAILED dead end - the journal line and the
			// DEAD ENDS warning are the planner's input, and the planner
			// (never the operator) re-plans the objective with a new
			// approach. The journal event is recorded by flushLoopPause
			// AFTER the queue knows the intent is terminal, so the console
			// never shows a dead-end event over a still-claimed intent.
			e.persistProgress(ctx, owner, in, turnTokens)
			if action.Pause == nil {
				action.Pause = &LoopPause{Tool: "worker", Reason: "repeated call", Kind: "repeat"}
			}
			_ = e.appendTrace(ctx, in, step, owner, "loop_pause", action.Pause.Tool, map[string]any{
				"intent_id":   in.ID,
				"fingerprint": action.Pause.Fingerprint,
				"tool":        action.Pause.Tool,
				"call":        action.Pause.Call,
				"kind":        action.Pause.Kind,
				"count":       action.Pause.Count,
				"reason":      action.Pause.Reason,
				"step":        step,
			})
			e.queueLoopPause(in.ID, action.Pause)
			return core.IntentFailed, action.Pause.Summary()

		case ActionWrite:
			if action.Write == nil {
				e.persistProgress(ctx, owner, in, turnTokens)
				continue
			}
			if action.Write.Kind == WriteFinding {
				e.reportFinding(passCtx, in, owner, step, action.Write)
				e.persistProgress(ctx, owner, in, turnTokens)
				continue
			}
			if err := e.applyWrite(ctx, in, action.Write); err != nil {
				_ = e.appendTrace(ctx, in, step, owner, "write_error", string(action.Write.Kind), map[string]any{"error": err.Error()})
				return core.IntentFailed, err.Error()
			}
			_ = e.appendTrace(ctx, in, step, owner, "write", string(action.Write.Kind), map[string]any{"title": action.Write.Title})

		case ActionTool:
			if e.deps.Tools == nil {
				_ = e.appendTrace(ctx, in, step, owner, "tool_denied", action.Name, map[string]any{"reason": "no tool runner wired"})
				return core.IntentFailed, "tool runner is not wired"
			}
			// passCtx, not ctx: a kill must unwind the call that is running.
			res, err := e.deps.Tools.Execute(passCtx, in, &ToolCall{Name: action.Name, Args: action.Args})
			if err != nil {
				_ = e.appendTrace(ctx, in, step, owner, "tool_error", action.Name, map[string]any{"error": err.Error()})
				if e.wasKilled(in.ID) {
					return core.IntentFailed, killSummary("")
				}
				if ctx.Err() != nil {
					return core.IntentPending, "cancelled"
				}
				return core.IntentFailed, err.Error()
			}
			turnTokens += res.Tokens
			e.charge(res.Tokens, 0)
			_ = e.appendTrace(ctx, in, step, owner, "tool", action.Name, map[string]any{
				"summary":    res.Summary,
				"payload":    json.RawMessage(res.Payload),
				"traffic_id": res.TrafficID,
			})

		default:
			_ = e.appendTrace(ctx, in, step, owner, "noop", "", nil)
		}
		e.persistProgress(ctx, owner, in, turnTokens)
	}
	return core.IntentDone, "max turns reached"
}

// persistProgress records the turn's spend on the durable intent so a
// reclaimed lease (expired worker) resumes with the budget already burned,
// and renews the owner's lease so a slow pass is not reaped mid-run. The
// in-memory TurnsUsed was already bumped by the caller's turn.
func (e *Engine) persistProgress(ctx context.Context, owner string, in *core.Intent, tokens int64) {
	in.TokensUsed += tokens
	if err := e.deps.Queue.Progress(ctx, in.ID, owner, tokens, 1, e.cfg.Lease); err != nil {
		return // stale owner / expired claim: do not resurrect the lease
	}
	e.renewMutationLease(ctx, in, owner)
}

func (e *Engine) applyWrite(ctx context.Context, in *core.Intent, w *Write) error {
	switch w.Kind {
	case WriteAsset:
		asset, _, err := e.deps.Graph.Observe(ctx, in.TaskID, e.task.CompanyID, w.Raw)
		if err != nil {
			return err
		}
		if asset != nil {
			_ = e.deps.Graph.MarkCoverage(ctx, in.TaskID, asset.ID, in.ID, core.CoverageUntested)
		}
		return nil
	case WriteFact:
		// Structured scope (Phase 3.1): a malformed scope is refused (the
		// worker sees the error and rewrites its fact plainly), never
		// silently trimmed into a different observation.
		body := w.Body
		if w.Scope != nil {
			scope, serr := core.NormalizeScope(w.Scope)
			if serr != nil {
				return serr
			}
			if scope != nil {
				raw, merr := json.Marshal(map[string]any{core.ScopeFactKey: scope})
				if merr != nil {
					return merr
				}
				// The scope block rides at the END of the body - older
				// readers (the console's plain-text fact view) see the
				// human text first, the one-line JSON last.
				body = strings.TrimSpace(body) + "\n" + string(raw)
			}
		}
		_, err := e.deps.Graph.RecordFact(ctx, in.TaskID, in.ID, w.Title, body, "worker", w.AssetID)
		return err
	case WriteHypothesis:
		return e.deps.Graph.AddHypothesis(ctx, &core.Hypothesis{
			TaskID: in.TaskID, IntentID: in.ID, Statement: w.Hypothesis,
			Status: w.Status, Evidence: w.Evidence,
		})
	case WriteCoverage:
		return e.deps.Graph.MarkCoverage(ctx, in.TaskID, w.AssetID, in.ID, core.CoverageTested)
	case WriteCapability:
		// Code-validated payload, rendered like the observation scope: the
		// human line first, the one-line JSON block last. Malformed
		// capabilities are refused - never padded into a different power.
		cap, cerr := NormalizeCapability(w.Capability)
		if cerr != nil {
			return cerr
		}
		raw, merr := json.Marshal(map[string]any{capabilityKey: cap})
		if merr != nil {
			return merr
		}
		title := fmt.Sprintf("%s: %s can %s %s", capabilityTitle, cap.Holder, cap.Verb, cap.Object)
		body := strings.TrimSpace(w.Body) + "\n" + string(raw)
		_, err := e.deps.Graph.RecordFact(ctx, in.TaskID, in.ID, title, body, "worker")
		return err
	case WriteGate:
		// Code-validated route fact (Phase 4.2): the human line names the
		// route, the block carries the structured payload the planner's
		// gate validation reads back.
		gate, gerr := NormalizeGate(w.Gate)
		if gerr != nil {
			return gerr
		}
		raw, merr := json.Marshal(map[string]any{gateKey: gate})
		if merr != nil {
			return merr
		}
		title := fmt.Sprintf("%s: %s%s - %s", gateTitle, orDash(gate.Host), gate.Path, gate.Reason)
		body := strings.TrimSpace(w.Body) + "\n" + string(raw)
		_, err := e.deps.Graph.RecordFact(ctx, in.TaskID, in.ID, title, body, "worker")
		return err
	default:
		return fmt.Errorf("orchestrator: unknown write %q", w.Kind)
	}
}

// reportFinding hands a candidate to the finding sink and traces the
// program's verdict. Fail closed: without a sink the candidate is not
// recorded at all - no unverified claim enters the graph (invariant 5).
func (e *Engine) reportFinding(ctx context.Context, in *core.Intent, owner string, step int, w *Write) {
	if e.deps.Findings == nil || w.Finding == nil {
		_ = e.appendTrace(ctx, in, step, owner, "finding_denied", "", map[string]any{
			"reason": "no finding sink wired",
		})
		return
	}
	id, verified, err := e.deps.Findings.Report(ctx, in, w.Finding)
	if err != nil {
		_ = e.appendTrace(ctx, in, step, owner, "finding_error", "", map[string]any{
			"error": err.Error(),
		})
		return
	}
	e.mu.Lock()
	fresh := !e.reportedFindings[id]
	if e.reportedFindings == nil {
		e.reportedFindings = map[string]bool{}
	}
	e.reportedFindings[id] = true
	e.mu.Unlock()
	passRunFrom(ctx).noteFinding(fresh)
	passRunFrom(ctx).noteVerdict(core.ProvenFinding{ID: id, Title: w.Finding.Title, URL: w.Finding.URL}, verified)
	_ = e.appendTrace(ctx, in, step, owner, "finding_reported", "", map[string]any{
		"finding_id": id,
		"verified":   verified,
		"title":      w.Finding.Title,
	})
}

func (e *Engine) appendTrace(ctx context.Context, in *core.Intent, step int, owner, kind, tool string, payload map[string]any) error {
	raw, _ := json.Marshal(payload)
	err := e.deps.Graph.AddTrace(ctx, &core.Trace{
		TaskID: in.TaskID, IntentID: in.ID, Step: step,
		Role: owner, Kind: kind, Tool: tool, Payload: raw,
	})
	if err != nil {
		log.Printf("orchestrator: persist trace role=%s kind=%s task=%s intent=%s: %v",
			owner, kind, in.TaskID, in.ID, err)
	}
	return err
}

// planTrace writes one planner decision immediately, stamped at decision
// time. It is safe inline now that graph.Service.AddTrace never wakes the
// planner: trace writes are observations, not plan inputs. Failures are
// logged rather than dropped silently - the traces panel is the only window
// into WHY the campaign did what it did (added an intent, noop'd, finished),
// so a missing planner line must be diagnosable.
func (e *Engine) planTrace(ctx context.Context, kind string, payload map[string]any) {
	raw, _ := json.Marshal(payload)
	taskID := ""
	if e.task != nil {
		taskID = e.task.ID
	}
	if err := e.deps.Graph.AddTrace(ctx, &core.Trace{
		TaskID: taskID, Role: "planner", Kind: kind, Payload: raw,
	}); err != nil {
		log.Printf("orchestrator: persist planner trace kind=%s task=%s: %v", kind, taskID, err)
	}
}

func (e *Engine) workView(ctx context.Context, in *core.Intent, step int) (*WorkContext, error) {
	task, err := e.deps.Graph.Task(ctx, in.TaskID)
	if err != nil {
		return nil, err
	}
	ov, err := e.deps.Graph.Overview(ctx, in.TaskID)
	if err != nil {
		return nil, err
	}
	traces, _ := e.deps.Graph.Traces(ctx, in.TaskID, 20)
	return &WorkContext{Task: task, Intent: in, Overview: ov, Traces: traces, Turn: step,
		LoopSkips: e.skippedCalls()}, nil
}

// skippedCalls snapshots the operator's loop-pause decisions for a pass.
func (e *Engine) skippedCalls() []LoopPause {
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.loopSkips) == 0 {
		return nil
	}
	out := make([]LoopPause, 0, len(e.loopSkips))
	for _, p := range e.loopSkips {
		out = append(out, *p)
	}
	return out
}

func (e *Engine) planView(ctx context.Context) (*PlanView, error) {
	ov, err := e.deps.Graph.Overview(ctx, e.task.ID)
	if err != nil {
		return nil, err
	}
	intents, err := e.deps.Queue.Pending(ctx, e.task.ID)
	if err != nil {
		return nil, err
	}
	pending, claimed, _ := e.deps.Queue.Counts(ctx, e.task.ID)
	e.mu.Lock()
	task := *e.task
	stagnant := e.stagnant
	e.mu.Unlock()
	tokensLeft := task.BudgetTokens - task.TokensUsed - task.WrapUpReserve
	if tokensLeft < 0 {
		tokensLeft = 0
	}
	view := &PlanView{
		Overview: ov, Intents: intents, Pending: pending, Claimed: claimed,
		TokensLeft: tokensLeft, TurnsLeft: task.BudgetTurns - task.TurnsUsed,
		StagnantTurns: stagnant,
	}
	if e.deps.FindingsForPlanner != nil {
		view.Findings = e.deps.FindingsForPlanner(ctx, e.task.ID)
	}
	if leases, lerr := e.deps.Graph.MutationLeases(ctx, e.task.ID); lerr == nil {
		view.MutationLeases = leases
	}
	if muts, merr := e.deps.Graph.Mutations(ctx, e.task.ID, mutationDepth); merr == nil {
		view.Mutations = muts
	}
	view.Gaps = e.observationGaps(ctx)
	view.Capabilities = e.capabilityView(ctx)
	view.TimeBoxNote = e.timeBoxNote()
	view.Briefing = e.cfg.Briefing
	if e.deps.Frontier != nil {
		view.TopUncovered = e.deps.Frontier.TopUncovered()
	}
	e.mu.Lock()
	view.FinishBounced = e.finishBounced
	// Reassess-on-stagnation (Phase 5.2): one wake before the stagnation
	// stop, the case file carries the CORRECTION - the model's last
	// waiting turn is an informed one.
	view.Stalled = e.stagnant > 0 && e.cfg.StagnationLimit > 1 && e.stagnant >= e.cfg.StagnationLimit-1
	// Worker width, so the planner can see a narrowing it set earlier and
	// widen it again (unconditional - not gated on any cfg limit).
	view.WorkerCeiling = e.workerPoolCeilingLocked()
	view.WorkerPoolSize = e.cfg.Workers
	e.mu.Unlock()
	view.Checkpoints = e.checkpointView(ctx)
	e.attachKnowledgeView(ctx, &task, view)
	// The campaign journal: the newest terminal intents, for the case file's
	// JOURNAL section (hot window), with the older ones rolled into the
	// COLD MEMORY digests (Phase 3.5). Optional - a queue that cannot look
	// back renders no journal rather than a wrong one.
	if rq, ok := e.deps.Queue.(RecentQueue); ok {
		if rec, rerr := rq.Recent(ctx, e.task.ID, journalDepth+coldDepth); rerr == nil {
			view.Recent = rec
			titleByID := map[string]string{}
			for _, g := range planGoals(view) {
				titleByID[g.ID] = g.Title
			}
			view.Cold = coldDigests(rec, func(id string) string { return titleByID[id] })
		}
	}
	followUp := followingUp(view)
	view.PassRoom = e.passRoom(pending+claimed, followUp)
	if !followUp && task.BudgetTokens > 0 {
		view.FollowUpHeld = min(tokensLeft, followUpHold(&task))
	}
	view.Fixations = fixationWarnings(view.Recent, view.Intents)
	// The attempt ledger, so the model can see how close the campaign is to
	// its goal_blocked stop and finish honestly before the code does it.
	if e.cfg.GoalAttempts > 0 {
		e.mu.Lock()
		attempts := e.attempts
		e.mu.Unlock()
		view.GoalAttempts = attempts
		view.GoalAttemptsLeft = e.cfg.GoalAttempts - attempts
		if view.GoalAttemptsLeft < 0 {
			view.GoalAttemptsLeft = 0
		}
	}
	// Phase 2A: the change delta since the planner's watermark. The model
	// reads what LANDED since its last decision before re-parsing the full
	// sections. Best-effort - a graph that cannot diff renders no delta
	// rather than a wrong one.
	if e.deps.Knowledge != nil && view.Knowledge != nil {
		e.mu.Lock()
		pseq := e.plannerSeq
		e.mu.Unlock()
		if changes, _, derr := e.deps.Knowledge.Diff(ctx, e.task.ID, pseq); derr == nil {
			view.Changes = changes
			view.ChangesSince = pseq
		}
	}
	// Phase 2C: the claimed passes, live. Composed only from recorded
	// state (queue lease, attempt correlation, traces).
	view.LivePasses = e.livePasses(ctx, view)
	// Phase 3A: the per-goal yield ledger, derived from the canonical
	// snapshot (rebuildable on resume by construction - no shadow state).
	view.GoalYield = buildGoalYield(view.Knowledge, view.Goals)
	return view, nil
}

// markPlannerSeq advances the planner's change watermark to the snapshot
// the model just decided on. Called after every successful Decide: the
// next turn's CHANGES SINCE LAST DECISION starts exactly after what this
// decision could see. A nil-knowledge view leaves the watermark alone.
func (e *Engine) markPlannerSeq(view *PlanView) {
	if view == nil || view.Knowledge == nil {
		return
	}
	e.mu.Lock()
	if view.Knowledge.Seq > e.plannerSeq {
		e.plannerSeq = view.Knowledge.Seq
	}
	e.mu.Unlock()
}

// attachKnowledgeView loads the canonical assessment graph into the planner
// read model. A missing campaign (legacy runs or a graph error) simply leaves
// the knowledge sections absent; it never invents data.
func (e *Engine) attachKnowledgeView(ctx context.Context, task *core.Task, view *PlanView) {
	ks := e.deps.Knowledge
	if ks == nil || task == nil {
		return
	}
	if snap, err := ks.Snapshot(ctx, task.ID); err == nil {
		view.Knowledge = snap
	}
	if gaps, err := ks.Gaps(ctx, task.ID); err == nil {
		view.KnowledgeGaps = gaps
	}
	if strings.TrimSpace(task.CompanyID) != "" {
		if hist, err := ks.History(ctx, knowledge.HistoryFilter{
			CompanyID: task.CompanyID, ExcludeCampaignID: task.ID, Limit: 12,
		}); err == nil {
			view.History = hist
		}
	}
}

// journalDepth is how many terminal intents the case file's journal renders.
const journalDepth = 8

// mutationDepth is how many recent mutation-audit rows the case file renders.
const mutationDepth = 12

// ---- lifecycle helpers ---------------------------------------------------

func (e *Engine) currentStatus() core.TaskStatus {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.status
}

// waitIfPaused parks a loop until Resume releases all of them at once. Only
// an operator pause holds a loop - the loop guard's dead ends complete their
// intents and never park the campaign.
func (e *Engine) waitIfPaused(ctx context.Context) bool {
	for {
		e.mu.Lock()
		held, resumed := e.status == core.TaskPaused, e.resumed
		e.mu.Unlock()
		if !held {
			return ctx.Err() == nil
		}
		select {
		case <-ctx.Done():
			return false
		case <-resumed:
		}
	}
}

func (e *Engine) budgetExhausted() (core.TerminalReason, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	t := e.task
	if t.BudgetTokens > 0 && t.TokensUsed+t.WrapUpReserve >= t.BudgetTokens {
		return core.ReasonBudget, true
	}
	if t.BudgetTurns > 0 && t.TurnsUsed >= t.BudgetTurns {
		return core.ReasonBudget, true
	}
	return "", false
}

// budgetWrapUp reports that the token budget is NEARLY spent: the planner
// gets a final wrap-up turn (case-file banner) to prove what is proven and
// finish honestly, instead of the hard stop cutting the campaign mid-
// investigation with intents still claimed. The hard exhausted check stays
// as the last-resort stop for a planner that ignores the banner.
func (e *Engine) budgetWrapUp() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	t := e.task
	if t == nil || t.BudgetTokens <= 0 {
		return false
	}
	if reason, done := func() (core.TerminalReason, bool) {
		if t.BudgetTokens > 0 && t.TokensUsed+t.WrapUpReserve >= t.BudgetTokens {
			return core.ReasonBudget, true
		}
		if t.BudgetTurns > 0 && t.TurnsUsed >= t.BudgetTurns {
			return core.ReasonBudget, true
		}
		return "", false
	}(); done {
		_ = reason
		return false // hard stop owns it from here
	}
	return t.TokensUsed+wrapUpWindow(t) >= t.BudgetTokens
}

// wrapUpWindow is the last part of the token budget, kept for concluding.
func wrapUpWindow(t *core.Task) int64 { return max(t.WrapUpReserve, t.BudgetTokens/10) }

func (e *Engine) intentBudgetExhausted(in *core.Intent) bool {
	if in.BudgetTokens > 0 && in.TokensUsed >= in.BudgetTokens {
		return true
	}
	return in.MaxTurns > 0 && in.TurnsUsed >= in.MaxTurns
}

func (e *Engine) charge(tokens int64, turns int) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.task == nil {
		return
	}
	if tokens > 0 {
		e.task.TokensUsed += tokens
	}
	if turns > 0 {
		e.task.TurnsUsed += turns
	}
}

func (e *Engine) finish(reason core.TerminalReason, status core.TaskStatus) {
	e.doneOnce.Do(func() {
		e.mu.Lock()
		e.status = status
		e.terminal = reason
		taskID, turns := "", 0
		if e.task != nil {
			taskID, turns = e.task.ID, e.task.TurnsUsed
		}
		cancel := e.cancel
		e.mu.Unlock()
		if taskID != "" {
			// Spend first: a reader that sees the terminal status also sees
			// what the run cost.
			used, budget := e.Spend()
			if err := e.deps.Graph.UpdateSpend(context.Background(), taskID, used, turns, budget); err != nil {
				log.Printf("orchestrator: record spend for %s: %v", shortID(taskID), err)
			}
			_ = e.deps.Graph.SetStatus(context.Background(), taskID, status, reason)
			// Phase 4: the terminal transition is the last safe boundary -
			// the final manifest records the campaign's closing state.
			e.checkpointCampaign(context.Background(), "terminal")
			// Terminal states are notification-worthy whatever the path:
			// goal proved, budget floor, goal blocked, environment breaker.
			// The spend rides along so a budget_exhausted close reads as
			// what it is: the campaign's own cap, with the numbers.
			e.fireOnEvent(&core.TaskEvent{
				TaskID: taskID,
				Kind:   "task_finished",
				Payload: map[string]any{
					"status":        string(status),
					"reason":        string(reason),
					"tokens_used":   used,
					"budget_tokens": budget,
				},
				CreatedAt: time.Now().UTC(),
			})
		}
		if cancel != nil {
			cancel()
		}
		if e.deps.OnTerminal != nil {
			e.deps.OnTerminal(status)
		}
		if e.deps.Cleanup != nil {
			e.deps.Cleanup()
		}
		close(e.done)
	})
}

// discoveryGate prevents the planner from repeating itself. The key is
// objective+approach: the same objective with a NEW approach is a
// re-planned attempt, not a repeat - a dead end must be re-attackable with
// a different plan. The Phase 1 anti-pollution layer; richer
// hypothesis-based gating arrives with the discovery agent.
type discoveryGate struct {
	mu   sync.Mutex
	seen map[string]bool
}

func newDiscoveryGate() *discoveryGate { return &discoveryGate{seen: map[string]bool{}} }

func (g *discoveryGate) allow(taskID, objective, approach string) bool {
	key := taskID + "|" + strings.ToLower(strings.Join(strings.Fields(objective), " ")) +
		"|" + strings.ToLower(strings.Join(strings.Fields(approach), " "))
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.seen[key] {
		return false
	}
	g.seen[key] = true
	return true
}
