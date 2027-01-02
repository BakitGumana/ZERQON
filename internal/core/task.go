package core

// Shared v2 engine types: the task/intent lifecycle and the dual-graph
// vocabulary. Phase 0 defines them so the storage schema, orchestrator and
// parity tests have one canonical shape; Phase 1 fills in behaviour.

import "time"

// TaskStatus is the lifecycle state of one autonomous task.
type TaskStatus string

const (
	TaskQueued    TaskStatus = "queued"
	TaskRunning   TaskStatus = "running"
	TaskPaused    TaskStatus = "paused"
	TaskDraining  TaskStatus = "draining"
	TaskDone      TaskStatus = "done"
	TaskFailed    TaskStatus = "failed"
	TaskCancelled TaskStatus = "cancelled"
)

// TerminalReason explains why a task stopped.
type TerminalReason string

const (
	ReasonGoalProved   TerminalReason = "goal_proved"
	ReasonBudget       TerminalReason = "budget_exhausted"
	ReasonTimeout      TerminalReason = "timeout"
	ReasonOperator     TerminalReason = "operator_stopped"
	ReasonError        TerminalReason = "error"
	ReasonNoIntents    TerminalReason = "no_intents"
	ReasonInterception TerminalReason = "interception_denied"
	ReasonModelFinish  TerminalReason = "model_finish"
	// ReasonGoalBlocked closes a campaign whose goal-directed passes stopped
	// producing progress: GoalAttempts consecutive exploit/audit intents
	// completed without a single new finding. An unreachable goal ("gain
	// admin access") must end the campaign honestly at the attempt limit,
	// not ride it to the token budget floor.
	ReasonGoalBlocked TerminalReason = "goal_blocked"
	// ReasonEnvironment closes a campaign whose execution layer is broken:
	// EnvFailLimit consecutive environment-class failures (docker daemon,
	// sandbox, egress boundary). The campaign did not fail; the machine
	// hosting it did, and no number of retries within the run can fix that.
	ReasonEnvironment TerminalReason = "environment_failed"
	// ReasonPlannerRefused closes a campaign whose planner kept sending
	// decisions the chassis had to refuse, after it had already recorded
	// findings. The findings stand, so the task is done, but the goal was
	// not declared reached.
	ReasonPlannerRefused TerminalReason = "planner_refused"
)

// Task is one autonomous engagement against one target.
type Task struct {
	ID             string            `json:"id"`
	Target         string            `json:"target"`
	Goal           string            `json:"goal"`
	Mode           string            `json:"mode"`
	Status         TaskStatus        `json:"status"`
	CompanyID      string            `json:"company_id"`
	CreatedBy      string            `json:"created_by"`
	BudgetTokens   int64             `json:"budget_tokens"`
	BudgetTurns    int               `json:"budget_turns"`
	TokensUsed     int64             `json:"tokens_used"`
	TurnsUsed      int               `json:"turns_used"`
	WrapUpReserve  int64             `json:"wrap_up_reserve"`
	CreatedAt      time.Time         `json:"created_at"`
	StartedAt      time.Time         `json:"started_at"`
	FinishedAt     time.Time         `json:"finished_at"`
	TerminalReason TerminalReason    `json:"terminal_reason"`
	Metadata       map[string]string `json:"metadata,omitempty"`
}

// IntentState is the queue state of one unit of work.
type IntentState string

const (
	IntentPending IntentState = "pending"
	IntentClaimed IntentState = "claimed"
	IntentDone    IntentState = "done"
	IntentFailed  IntentState = "failed"
	IntentDead    IntentState = "dead"
)

// ProvenFinding is a finding whose proof the program accepted.
type ProvenFinding struct{ ID, Title, URL string }

// Intent is the only thing a worker may execute. The planner creates it.
type Intent struct {
	ID        string
	TaskID    string
	GoalID    string
	Objective string
	// Approach is the planner's plan for HOW a worker should pursue the
	// objective: which technique, parameter or path to try. The planner
	// re-plans it when a pass proves the previous one a dead end, so the
	// dedupe keys on objective+approach: the same objective with a NEW
	// approach is a genuinely new attempt. Empty = the planner gave no
	// plan (deterministic recon kinds, the heuristic ladder).
	Approach string
	// Mutation marks an intent whose worker may change target state (a
	// state-changing request, write, upload, patch or scanner). The planner
	// declares it; the engine serializes mutating intents per host with a
	// mutation lease so two workers never mutate one host at once.
	Mutation bool
	// Host is the hostname a mutating intent acts on. The planner sets it
	// explicitly; the engine falls back to the task target's host when the
	// planner leaves it empty.
	Host string
	// Hypothesis (Phase 4.1) is the claim this
	// intent tests, declared by the planner. The engine records it as a
	// hypothesis-ledger row linked to the intent and settles it at
	// completion: a completed pass without a finding REFUTES the claim
	// (tested, not proven), one with a finding SUPPORTS it, an errored
	// pass leaves it open (inconclusive - the test never ran).
	Hypothesis string
	// EvidenceExpectation (C2 decision contract): the evidence
	// kind the planner promises this attempt binds on success. Validated at
	// planning time against the kinds the ledger can emit; carried to the
	// attempt record so promise-vs-delivery is scoreable.
	EvidenceExpectation string
	// HypothesisKillsIf (C5): the refutation criterion declared
	// with the intent's hypothesis - what observation kills the claim.
	HypothesisKillsIf string
	// HypothesisRef reopens an existing ledger entry: the
	// planner cites a refuted hypothesis it wants to re-test with a NEW
	// approach. The planner's validation rejects re-testing a refuted
	// claim with the same approach.
	HypothesisRef string
	// GateRef (Phase 4.2) cites a GATE fact the intent plans
	// around: targeting a gated route without citing its id is refused by
	// the planner's validation.
	GateRef string
	// Structured attempt fields (strict chassis). The approach signature is
	// built from structured dimensions instead of free-form prose so the
	// chassis can recognise a repeat deterministically: what surface, which
	// question, which technique, which payload family, which auth context.
	// Empty dimensions fall back to the scenario's target/question/approach.
	Surface       string
	Question      string
	Technique     string
	PayloadFamily string
	AuthContext   string
	Expected      string
	StopCondition string
	// ChangedBecause is the named premise that changed since a
	// prior attempt with the same signature. A repeat without one is refused;
	// the planner must explain what is different now.
	ChangedBecause string
	// PremiseRefs (Phase 3B) are the record ids the planner
	// cites as the changed premise: evidence, entity, hypothesis or
	// attempt records from the case file. A repeat after a prior VALID
	// attempt requires at least one premise ref newer than that attempt.
	PremiseRefs []string
	// ExtendOf (Phase 5.3) marks this intent as the ONE bounded
	// extension of a delegated pass: the pass finished with a concrete next
	// step (extend_with) and the engine queued it as its own intent.
	ExtendOf string
	AssetIDs []string
	// Requires lists goal ids that must be proved before this intent may
	// run, in addition to the intent's own goal dependencies.
	Requires []string
	// Incomplete says why the pass stopped before it finished its test (the
	// model failed, the step cap, repeated invalid calls); empty = it
	// finished. In-memory only: the engine sets it between run and commit.
	Incomplete string
	// Found counts the findings this pass reported, FoundNew those the
	// campaign did not know yet. In-memory only, like Incomplete.
	Found, FoundNew int
	// Proven lists the findings of this pass whose proof the program
	// accepted. In-memory only, like Incomplete.
	Proven []ProvenFinding
	// Blocked is a read-model hint: the todolist gate currently refuses
	// this intent. It is never persisted.
	Blocked       bool
	Priority      int
	State         IntentState
	LeaseOwner    string
	LeaseUntil    time.Time
	MaxTurns      int
	BudgetTokens  int64
	TokensUsed    int64
	TurnsUsed     int
	ResultSummary string
	CreatedAt     time.Time
	StartedAt     time.Time
	FinishedAt    time.Time
}

// NodeKind is the kind of an exploration-graph node.
type NodeKind string

const (
	NodeGoal    NodeKind = "goal"
	NodeIntent  NodeKind = "intent"
	NodeFact    NodeKind = "fact"
	NodeFinding NodeKind = "finding"
	NodeHint    NodeKind = "hint"
)

// ExplorationNode is one node in the task-local exploration graph.
type ExplorationNode struct {
	ID        string    `json:"id"`
	TaskID    string    `json:"task_id"`
	Kind      NodeKind  `json:"kind"`
	Title     string    `json:"title"`
	Body      string    `json:"body,omitempty"`
	Status    string    `json:"status,omitempty"`
	CreatedBy string    `json:"created_by,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

// EdgeKind is the typed relationship between exploration nodes.
type EdgeKind string

const (
	EdgeSpawns      EdgeKind = "spawns"
	EdgeDerivedFrom EdgeKind = "derived_from"
	EdgeYields      EdgeKind = "yields"
	EdgeProves      EdgeKind = "proves"
)

// ExplorationEdge links two exploration nodes.
type ExplorationEdge struct {
	TaskID string   `json:"task_id"`
	Src    string   `json:"src"`
	Dst    string   `json:"dst"`
	Edge   EdgeKind `json:"edge"`
}

// AssetKind is the kind of a shared-graph asset.
type AssetKind string

const (
	AssetRootDomain AssetKind = "root_domain"
	AssetSubdomain  AssetKind = "subdomain"
	AssetIP         AssetKind = "ip"
	AssetService    AssetKind = "service"
	AssetApp        AssetKind = "app"
	AssetEndpoint   AssetKind = "endpoint"
)

// GraphAsset is a program-computed node in the shared asset graph. Parent and
// DedupKey are derived by the program, never submitted by a model.
type GraphAsset struct {
	ID        string    `json:"id"`
	CompanyID string    `json:"company_id"`
	Kind      AssetKind `json:"kind"`
	Key       string    `json:"key"`
	Value     string    `json:"value"`
	ParentID  string    `json:"parent_id,omitempty"`
	DedupKey  string    `json:"dedup_key,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// CoverageState is the per-task tested/untested state of an asset.
type CoverageState string

const (
	CoverageUntested   CoverageState = "untested"
	CoverageTested     CoverageState = "tested"
	CoverageOutOfScope CoverageState = "out_of_scope"
)

// CoverageEntry is one row of the coverage ledger.
type CoverageEntry struct {
	TaskID       string        `json:"task_id"`
	AssetID      string        `json:"asset_id"`
	State        CoverageState `json:"state"`
	LastIntentID string        `json:"last_intent_id,omitempty"`
	UpdatedAt    time.Time     `json:"updated_at"`
}
