package orchestrator

// The runtime assembler (roadmap v2-runtime stage 1): one constructor that
// turns configuration into a wired Engine + Task. Used by `--engine v2`
// (CLI) and the console's v2 run endpoint, so both drive the exact same
// stack and neither can quietly build a different one.
//
// Identity contract: the task ID equals the scan id in the findings store -
// one id for task/scan, so exploiter findings, `zerqon report`, and the v2
// overview all line up without a join table.

import (
	"context"
	"fmt"
	"log"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/BakitGumana/zerqon/internal/browserfetch"
	"github.com/BakitGumana/zerqon/internal/core"
	"github.com/BakitGumana/zerqon/internal/egress"
	"github.com/BakitGumana/zerqon/internal/enrich"
	"github.com/BakitGumana/zerqon/internal/evidence"
	"github.com/BakitGumana/zerqon/internal/exploiter"
	"github.com/BakitGumana/zerqon/internal/graph"
	"github.com/BakitGumana/zerqon/internal/knowledge"
	"github.com/BakitGumana/zerqon/internal/llm"
	"github.com/BakitGumana/zerqon/internal/llmpool"
	"github.com/BakitGumana/zerqon/internal/policy"
	"github.com/BakitGumana/zerqon/internal/sandbox"
	"github.com/BakitGumana/zerqon/internal/skills"
	"github.com/BakitGumana/zerqon/internal/storage"
	"github.com/BakitGumana/zerqon/internal/tools"
	"github.com/BakitGumana/zerqon/internal/traffic"
	"github.com/google/uuid"
)

// CampaignWorkers is the fixed team size every campaign runs with: five
// worker loops claiming from one leased queue. Not operator-configurable
// by design - the team shape is part of the engine, not a per-run knob.
const CampaignWorkers = 5

// RuntimeConfig is everything BuildRuntime needs.
type RuntimeConfig struct {
	Target string
	Goal   string
	Mode   string // v1 mode string, reused as the task mode
	// ContinueGoal reopens a finished task for a new objective: the recorded
	// goals, findings and evidence stay as proved context, this goal is
	// decomposed into fresh open goals, and the budget starts fresh.
	// Empty = a normal run or resume.
	ContinueGoal string

	Store *storage.Store // findings + scan row (required)
	Model llm.ChatClient // the exploiter workers' model (required)

	// ModelOutage is how long the campaign waits out a model provider that is
	// temporarily unavailable. Zero = the llm package defaults.
	ModelOutage llm.Outage

	Session     *tools.SessionCreds    // optional: authed runs
	Reauth      *tools.SessionReauther // optional: live re-login when the session expires mid-run
	Skills      []string               // optional: pack names for the briefing
	MaxSteps    int                    // optional: exploiter steps per pass
	Traffic     traffic.Store          // optional: nil = in-memory
	Planner     Planner                // optional: explicit planner override (tests inject scripted ones)
	PlannerMode string                 // optional: llm|auto (auto = llm; the campaign is AI-planned - anything else errors)
	// Graph and Findings override the engine's graph service and finding
	// sink - the console passes its Postgres-backed ones so campaigns are
	// observable in the v2 endpoints and findings land in the evidence
	// store (verified). Nil = in-memory graph, no sink.
	Graph    *graph.Service
	Findings FindingSink
	// EvidenceStore (optional) lets the workers' tools bind proof to
	// findings and read the finding-evidence rows. The console passes its
	// Postgres-backed store; nil = the bind/get tools report honestly.
	EvidenceStore evidence.Store
	TaskID        string        // optional: reuse an existing scan id
	WorkspaceID   string        // optional: workspace the scan row belongs to ("" = default workspace)
	Budget        int64         // optional: task token budget (0 = default)
	Lease         time.Duration // optional: intent lease (0 = 2h - a full pass outlives the 2m default)
	NoSpawn       bool          // optional: refuse child agents in passes
	// AllowWrites unlocks risk:write / risk:destructive tools in the workers'
	// passes (bash, sqli, xss_scan, ...). Off = the exploiter loop refuses
	// them before the pipeline; on = the loop passes them to the pipeline,
	// where the operator's rules, approvals, turbo switch and sandbox still
	// gate every call. Inherited by child agents, never widened.
	AllowWrites bool
	Role        string // optional: mission flavor for passes
	// GoalAttempts caps consecutive unproductive goal-directed passes before
	// the campaign closes with goal_blocked (0 = runtime default 5, negative
	// = unlimited). An unreachable goal must end the campaign, not ride it
	// to the token floor.
	GoalAttempts int

	// Governance (gap-closure A1). Rules come from the console's
	// interception store when Intercept is wired; Approvals overrides the
	// default approver (deny-closed, or turbo when Turbo is set). Traces
	// overrides the graph-backed decision sink.
	Intercept storage.InterceptStore
	Rules     *policy.Rules
	Approvals policy.Approvals
	Traces    policy.TraceSink
	Turbo     bool // initial turbo state (asks auto-accepted, deny rules still always refuse)
	// TurboSwitch is the pipeline's LIVE turbo switch: the console flips it
	// per task while the campaign runs. Nil = a fresh switch seeded from
	// Turbo.
	TurboSwitch *policy.TurboSwitch
	// Scope is the OPT-IN target gate (A1): out-of-scope targets ask
	// through the approvals queue. Nil = the no-host-restrictions default
	// posture, exactly as the operator chose it.
	Scope *policy.ScopeGate
	// SharedBrowser (governance C): when wired, the workers' browser tool
	// rides the console's shared tab under the agent/operator lease - the
	// console's take-over acts on the SAME tab the agent works in. Nil =
	// per-call headless tabs (classic behavior).
	SharedBrowser *browserfetch.SharedBrowser
	// Rewrites (governance D3/D4): the operator's replay rewrite rules.
	// Nil = the workers' replays stay verbatim.
	Rewrites storage.RewriteStore
	// OnEvent is the campaign's notification hook (loop pauses, terminal
	// states) - the console bridges it to the operator's webhook. Nil = no
	// notifications.
	OnEvent func(core.TaskEvent)
	// OOB (Phase 2.1): the campaign's out-of-band callback listener and
	// canary domain. Worker passes generate per-pass canaries against the
	// listener (briefing + in-pass polling, exactly like the agent tier)
	// and register them with the engine, whose poll loop turns fresh hits
	// into planner-waking facts. Nil = no OOB detection this campaign.
	OOB       core.OOBRecorder
	OOBDomain string
	// CompanyID scopes the campaign for cross-campaign history: prior
	// attempts against the same company are decision context, never
	// evidence. Empty = this campaign stands alone (no history read).
	CompanyID string
	// Knowledge is the canonical assessment graph service. Nil = one is
	// built here: durable (Postgres) when the campaign graph is
	// PostgreSQL-backed, in-memory otherwise.
	Knowledge *knowledge.Service
	// TimeBox bounds when the campaign works and what ends it. Nil = none.
	TimeBox *TimeBox
	// Briefing is operator reference data for the planner's case file.
	Briefing string
	// EgressAllow replaces the default allowlist (target + subdomains),
	// e.g. with exactly the hosts a signed scope names. Nil = default.
	EgressAllow []string
}

// V2LeaseDefault covers a full exploitation pass: the 2m phase-1 default
// would requeue an intent mid-run and duplicate real work.
const V2LeaseDefault = 2 * time.Hour

// BuildRuntime wires the engine. It creates the scan row (task id = scan
// id) and the task directory; it does NOT start the run.
func BuildRuntime(ctx context.Context, rc RuntimeConfig) (*Engine, *core.Task, error) {
	if rc.Store == nil {
		return nil, nil, fmt.Errorf("orchestrator: no findings store wired")
	}
	if rc.Model == nil {
		return nil, nil, fmt.Errorf("orchestrator: no model wired (v2 passes need one)")
	}
	if strings.TrimSpace(rc.Target) == "" {
		return nil, nil, fmt.Errorf("orchestrator: empty target")
	}

	taskID := rc.TaskID
	if taskID == "" {
		taskID = uuid.NewString()
	}
	// One id for task + scan: findings, report and overview line up.
	// Existing rows (console tasks, reused scans) are honored, not
	// re-inserted. The workspace link is what puts a v2 campaign's scan
	// in the console's per-workspace Export screen; an existing row that
	// predates the link is repaired when we know the workspace.
	if existing, gerr := rc.Store.GetScan(taskID); gerr != nil || existing == nil {
		if err := rc.Store.CreateScan(&core.ScanResult{
			ID: taskID, Target: rc.Target, Mode: orDefault(rc.Mode, "v2"), Status: "running",
			WorkspaceID: rc.WorkspaceID,
		}); err != nil {
			return nil, nil, fmt.Errorf("orchestrator: create scan row: %w", err)
		}
	} else if rc.WorkspaceID != "" && existing.WorkspaceID == "" {
		_ = rc.Store.SetScanWorkspace(taskID, rc.WorkspaceID)
	}

	// Tool stack: the offensive registry behind the same pipeline every
	// other tier uses. Traffic defaults to in-memory for CLI runs; the
	// console passes its shared store.
	trafficStore := rc.Traffic
	if trafficStore == nil {
		trafficStore = traffic.NewMemoryStore()
	}
	reg, err := tools.Offensive()
	if err != nil {
		return nil, nil, fmt.Errorf("orchestrator: tool registry: %w", err)
	}
	// Skills load from BOTH directories (Phase 5.1): the repo-shipped
	// templates and the distilled packs a finished campaign earned - the
	// distilled copy supersedes a shipped pack with the same name.
	skStore, err := skills.LoadDirs(skills.DirFromEnv(), skills.DistilledDir())
	if err != nil {
		return nil, nil, fmt.Errorf("orchestrator: skills: %w", err)
	}
	skillNames := skStore.Names()
	if skStore.Count() > 0 {
		// Embedding enrichment is best-effort: on failure keyword
		// retrieval still works, so the error is deliberately dropped.
		_ = skStore.Enrich(ctx, rc.Model)
		if err := reg.Register(&tools.SkillTool{Store: skStore, Embed: rc.Model.Embed}, true); err != nil {
			return nil, nil, fmt.Errorf("orchestrator: load_skill: %w", err)
		}
	}

	// Windows: docker rejects a backslash relative path as a volume name;
	// an absolute forward-slash path is a valid bind mount everywhere.
	taskDir := "data/sandbox/tasks/" + sanitizeTaskID(taskID)
	if abs, aerr := filepath.Abs(taskDir); aerr == nil {
		taskDir = filepath.ToSlash(abs)
	}
	env := &tools.Env{
		TaskID: taskID, TaskDir: taskDir, Traffic: trafficStore,
		Session:       rc.Session,
		Reauth:        rc.Reauth,
		SharedBrowser: rc.SharedBrowser,
	}
	// campaignGraph lands after its construction below; the tools that read
	// the campaign's own state (wait_for_lease) get it there.

	// Campaign shape comes first: the pipeline's budget gate and audit sink
	// are seeded from it, and both are constructed before the pipeline is.
	cfg := DefaultConfig()
	// Multi-worker: each worker loop claims one leased intent at a time; the
	// queue's claim is atomic, so N loops run N independent intents in
	// parallel. Fixed at CampaignWorkers for every campaign (the operator
	// decision): the team shape is the engine's, not a per-run knob.
	// In strict mode the worker loops do not exist - the closed-loop chassis
	// runs the single attempt itself - but the pool must still be non-empty
	// (the dispatch worker is the attempt's executor).
	cfg.Workers = CampaignWorkers
	// Production cutover (autonomous v2): every runtime campaign runs the
	// closed-loop chassis - planner decides one bounded attempt, the chassis
	// executes and commits it, the planner is consulted again. The legacy
	// concurrent planner stays only for the direct NewWithDeps test surface.
	cfg.Strict = true
	cfg.Lease = orDur(rc.Lease, V2LeaseDefault)
	cfg.IntentTurns = 1 // a delegated pass completes in one turn
	// v2 budget defaults sized for LOCAL model accounting: Ollama counts
	// the re-sent transcript as prompt tokens on every turn, so one
	// exploitation pass legitimately reports hundreds of thousands of
	// "tokens" and a real multi-wave engagement burns millions - the
	// v1-derived 500k default truncated campaigns mid-pass and the 2M
	// first guess still died mid-investigation (budget_exhausted with
	// claimed intents and the planner never consulted about wrapping up).
	cfg.TaskBudget, cfg.TaskBudgetDefaulted = 8_000_000, true
	cfg.IntentBudget = 600_000
	cfg.WrapUpReserve = 50_000
	cfg.TimeBox = rc.TimeBox
	cfg.Briefing = rc.Briefing
	cfg.ContinueGoal = strings.TrimSpace(rc.ContinueGoal)
	if rc.Budget > 0 {
		cfg.TaskBudget, cfg.TaskBudgetDefaulted = rc.Budget, false
	}
	switch {
	case rc.GoalAttempts > 0:
		cfg.GoalAttempts = rc.GoalAttempts
	case rc.GoalAttempts < 0:
		cfg.GoalAttempts = 0 // operator asked for unlimited
	}
	campaignGraph := rc.Graph
	if campaignGraph == nil {
		campaignGraph = graph.New(graph.NewMemoryStore())
	}
	// Pair the durable intent queue with the graph's database when the graph
	// is PostgreSQL-backed. The old unconditional memory queue left
	// engine.intents empty while traces carried random memory queue intent
	// ids, so every worker/policy trace failed its FK and silently vanished;
	// memory graphs keep the memory queue (no FK constraint, and unit tests
	// drive graphs without a database).
	var queue Queue = NewMemoryQueue()
	if db := campaignGraph.PostgresDB(); db != nil {
		queue = NewPostgresQueue(db)
	}
	// The canonical assessment graph pairs with the same database, exactly
	// like the queue: durable campaigns on Postgres, offline runs in memory.
	// The console passes its own service so the read API and the engine
	// share one store; a nil here gets the correctly-backed default.
	knowledgeSvc := rc.Knowledge
	if knowledgeSvc == nil {
		if db := campaignGraph.PostgresDB(); db != nil {
			knowledgeSvc = knowledge.New(knowledge.NewPostgresStore(db))
		} else {
			knowledgeSvc = knowledge.New(knowledge.NewMemoryStore())
		}
	}
	// Campaign checkpoints (Phase 4) pair with the same database: durable
	// manifests on Postgres, honestly none for memory-only runs (nothing
	// survives the process there). The canonical record always wins on
	// divergence; the manifest validates and reports.
	var checkpoints CheckpointStore
	if db := campaignGraph.PostgresDB(); db != nil {
		if cpStore, cpErr := NewPostgresCheckpointStore(db); cpErr == nil {
			checkpoints = cpStore
		} else {
			// A broken checkpoint store must never block the campaign: the
			// canonical record is the truth. Degrade to no checkpoints,
			// loudly.
			log.Printf("orchestrator: checkpoints disabled (%v); resume proceeds from the canonical record", cpErr)
		}
	}
	// Every model call of the campaign (planner, decomposition, passes, child
	// agents) waits out a temporary provider outage instead of failing, and is
	// charged to the campaign as it returns.
	var eng *Engine
	patient := func(c llm.ChatClient) llm.ChatClient {
		return &llm.Patient{ChatClient: c, Outage: rc.ModelOutage,
			OnOutage: func(err error, limit time.Duration) {
				recordModelOutage(campaignGraph, taskID, err, limit)
			},
			OnUsage: func(ctx context.Context, u llm.Usage) { eng.chargeModel(ctx, u) }}
	}
	model := patient(rc.Model)
	// The frontier matrix (Phase 3.3) is built here so the terminal hook
	// can distill its mechanism vocabulary into the campaign's skill pack.
	frontier := NewFrontier()
	// The worker's proof + trace tools (B1/B2) ride the same stores the
	// console and the engine read.
	env.Graph = campaignGraph
	if rc.Rewrites != nil {
		rw := rc.Rewrites
		env.Rewrites = func(ctx context.Context) ([]traffic.RewriteRule, error) {
			rules, err := rw.ListRewrites(ctx)
			if err != nil {
				return nil, err
			}
			// Only enabled rules reach the tool; the store keeps the rest
			// for the operator's CRUD.
			enabled := make([]traffic.RewriteRule, 0, len(rules))
			for _, r := range rules {
				if r.Enabled {
					enabled = append(enabled, r)
				}
			}
			return enabled, nil
		}
	}
	if rc.EvidenceStore != nil {
		env.Evidence = evidence.NewVerifier(rc.EvidenceStore, trafficStore, campaignGraph)
		// B3: ingest_scan_output proposes findings through the same
		// program-owned verifier path (fingerprint, verdict, dedup).
		env.Findings = evidenceFindingSink{
			v: env.Evidence, taskID: taskID,
		}
		// Late proof credits the running pass: when bind_finding_traffic
		// completes a finding's differential, note the verdict on the pass
		// context so its coverage question confirms in this pass instead of
		// waiting for a later one to re-report. A tool call with no pass in
		// its context (chat) is a safe no-op.
		ev := env.Evidence
		env.OnProven = func(ctx context.Context, findingID string) {
			pass := passRunFrom(ctx)
			if pass == nil {
				return
			}
			f, err := ev.Store().GetFinding(ctx, findingID)
			if err != nil || f == nil {
				return
			}
			pass.noteVerdict(core.ProvenFinding{ID: f.ID, Title: f.Title, URL: f.URL}, true)
			eng.noteProven(f.ID, f.Title, string(f.Severity))
		}
	}

	// Governance (A1): rules, approvals, budget gate and the decision trace
	// sink. Before this wiring the pipeline ran with an empty rule set, no
	// budget and no audit - sandbox + frame were the only gates left.
	rules := rc.Rules
	if rules == nil {
		loaded, rerr := RulesFromIntercept(ctx, rc.Intercept)
		if rerr != nil {
			return nil, nil, rerr
		}
		rules = loaded
	}
	approvals := rc.Approvals
	if approvals == nil {
		if rc.Turbo {
			approvals = policy.NewTurboApprovals()
		} else {
			// Headless default: an ask rule is DECLINED, never silently
			// allowed. The console passes its pending-approval queue.
			approvals = policy.NewMemoryApprovals(nil)
		}
	}
	traces := rc.Traces
	if traces == nil {
		// The graph service is both the trace sink and the mutation-ledger
		// recorder: executed write/destructive calls land in engine.mutations
		// (Phase 1.2) with the bound traffic id and host lease.
		traces = GraphTraceSink{G: campaignGraph, M: campaignGraph}
	}

	runner := &sandbox.PolicyRunner{
		Backend:  sandbox.NewDefaultBackend(),
		TaskRoot: "data/sandbox/tasks",
		Image:    sandbox.WorkerImageFromEnv(),
		Net:      sandbox.WorkerNetFromEnv(),
	}
	// Enforced egress (A2): the campaign's workers get a task-internal
	// network whose only exit is the allowlisted, DNS-pinning, audited
	// proxy sidecar. Target + its subdomains are seeded; anything else is
	// denied, audited, and visible in the console's egress view.
	egressAllowlist := egress.AllowlistForTarget(rc.Target)
	if rc.EgressAllow != nil {
		egressAllowlist = rc.EgressAllow
	}
	if err := runner.EnforceEgress(ctx, taskID, egressAllowlist); err != nil {
		return nil, nil, fmt.Errorf("orchestrator: egress boundary: %w", err)
	}
	// The boundary is up. Until the engine owns its Cleanup (below), ANY
	// early return from assembly must close it here, or the proxy sidecar
	// and its internal network leak (observed: containers piled up one per
	// failed/partially-built runtime).
	boundaryOwnedByEngine := false
	defer func() {
		if !boundaryOwnedByEngine {
			runner.CloseEgress()
		}
	}()
	// In-process tools never cross that sidecar: bind them separately.
	if err := env.BindNetwork(networkPolicyFor(rc, egressAllowlist, runner.EgressAuditPath())); err != nil {
		return nil, nil, fmt.Errorf("orchestrator: %w", err)
	}
	warnSink := &campaignWarnings{graph: campaignGraph, taskID: taskID}
	runner.Warn = warnSink.warn
	// MCP servers (B5): remote tools attach to the SAME registry, behind the
	// SAME pipeline (invariant 6 applies to them like every other tool).
	// Config: ZERQON_MCP_CONFIG or ~/.zerqon/mcp-servers.json. A broken
	// server degrades to a warning, never a failed campaign.
	mcpAttach(ctx, reg, warnSink.warn)
	// The turbo switch is the console's live handle: seed it from the run's
	// initial state when the caller did not bring one.
	turboSwitch := rc.TurboSwitch
	if turboSwitch == nil {
		turboSwitch = policy.NewTurboSwitch(rc.Turbo)
	}
	pipe, err := policy.New(policy.Options{
		Sandbox:   runner,
		InProcess: &tools.InProcessRunner{Reg: reg, Env: env},
		Rules:     rules,
		Approvals: approvals,
		Budgets:   BudgetsFor(taskID, cfg),
		Traces:    traces,
		ToolRisk: func(name string) string {
			if e, ok := reg.Get(name); ok && e.Tool != nil {
				return string(e.Tool.Risk())
			}
			return ""
		},
		WrapUpReserve: cfg.WrapUpReserve,
		Turbo:         turboSwitch,
		// OPT-IN target gate (A1): nil = the no-host-restrictions posture
		// the operator chose stays exactly as it was.
		Scope: rc.Scope,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("orchestrator: pipeline: %w", err)
	}

	planner := rc.Planner
	if planner == nil {
		switch strings.ToLower(strings.TrimSpace(rc.PlannerMode)) {
		case "llm", "auto", "":
			// The runtime already requires a model: auto = the LLM
			// planner. The model is the only decision maker - invalid
			// replies get a correction and the model retries its own
			// decision; a model that keeps failing ends the campaign
			// honestly instead of running a secret deterministic one.
			planner = &LLMPlanner{Model: model, Boundary: pipe.Boundary()}
		default:
			// AI-only campaigns (the operator's requirement): there is no
			// deterministic planner mode and no fallback behind the LLM. A
			// caller asking for one gets an honest error, never a silent
			// ladder.
			return nil, nil, fmt.Errorf("campaigns are AI-planned: %q is not a planner mode (no model behind the model)", rc.PlannerMode)
		}
	}
	// The planner's evidence view: findings from the evidence store (the
	// engine's sink: exploiter report_finding + the reconn bridge) plus
	// the relational scan findings (the module ladder's detections),
	// merged and severity-ordered. The case file renders both, so "the
	// goal is already satisfied" is decidable from recorded results
	// instead of being re-asked with another blind pass.
	findingsForPlanner := func(ctx context.Context, taskID string) []FindingBrief {
		var evs []evidence.Finding
		if rc.EvidenceStore != nil {
			if list, err := rc.EvidenceStore.ListFindings(ctx, taskID, 0); err == nil {
				evs = list
			}
		}
		var sfs []storage.Finding
		if rc.Store != nil {
			if list, err := rc.Store.ListFindings(taskID); err == nil {
				sfs = list
			}
		}
		return plannerFindingsFrom(evs, sfs)
	}

	exploitWorker := &ExploiterWorker{
		QuotePresent: func(ctx context.Context, trafficID, quote string) (bool, error) {
			return evidence.QuotePresent(ctx, trafficStore, trafficID, quote)
		},
		ControlProblem: func(ctx context.Context, attackID, controlID, quote string) (string, error) {
			return evidence.ControlProblem(ctx, trafficStore, attackID, controlID, quote)
		},
		TrafficURL: func(ctx context.Context, trafficID string) string {
			rec, _, _, err := trafficStore.Get(ctx, trafficID)
			if err != nil || rec == nil {
				return ""
			}
			return rec.URL
		},
		Model: model,
		Exec:  &exploiter.PipelineExecutor{Pipe: pipe},
		// The passes frame their briefings' target-derived grounding and
		// clip tool results through the pipeline's own boundary: one nonce
		// space, one env switch (invariant 9 across the whole campaign).
		Boundary: pipe.Boundary(),
		// The discovered-credential ledger (inventory #8b) is one per
		// campaign: a credential any pass harvested stays gated for every
		// later pass and child until the operator approves.
		Credentials: exploiter.NewCredentialWatch(rc.Session),
		Registry:    reg,
		Store:       rc.Store,
		Target:      rc.Target,
		Role:        exploiter.Role(strings.TrimSpace(rc.Role)),
		OutputDir:   taskDir,
		Skills:      skillNames,
		MaxSteps:    rc.MaxSteps,
		AllowWrites: rc.AllowWrites,
		Findings:    rc.Findings,
		// The pass brief grounds on the same merged findings view the
		// planner reads (Phase 5.3 fix): no pass is blind to prior
		// discoveries, so it extends the campaign instead of re-reporting.
		FindingsContext: findingsForPlanner,
		Graph:           campaignGraph,
		OOB:             rc.OOB,
		OOBDomain:       rc.OOBDomain,
	}
	// Dispatch by intent kind (stage 2): recon intents run AI-planned
	// mapping passes (the model decides the discovery steps); exploit/audit
	// intents delegate to the exploiter pass. The engine round-robins
	// workers WITHIN one intent, so a single dispatch worker is the honest
	// selection point. There is NO deterministic worker in v2: the campaign
	// is the AI's brain with code skeleton - every dispatch is a model pass.
	reconWorker := NewReconWorker(exploitWorker)
	reconWorker.Knowledge = knowledgeSvc
	// Mid-run control: the planner's steer_work lands in this inbox and
	// reaches the running pass at its next step boundary.
	steers := NewSteerInbox()
	exploitWorker.Steers = steers
	// Graph-as-tools + coverage: hand the passes the campaign's knowledge
	// graph and scope gate. Every write is attributed to this campaign; the
	// scope gate only widens through the operator's approval inside the tool.
	for _, name := range reg.Names() {
		entry, ok := reg.Get(name)
		if !ok {
			continue
		}
		if w, can := entry.Tool.(interface{ SetKnowledge(*knowledge.Service) }); can {
			w.SetKnowledge(knowledgeSvc)
		}
		if w, can := entry.Tool.(interface{ SetScope(*policy.ScopeGate) }); can {
			w.SetScope(rc.Scope)
		}
		if w, can := entry.Tool.(interface{ SetRegistry(*tools.Registry) }); can {
			// make_tool registers its authored tools into the SAME task
			// registry the exploiter loop reads - the overlay dies with
			// the campaign.
			w.SetRegistry(reg)
		}
	}
	worker := &dispatchWorker{byKind: map[string]Worker{
		IntentKindRecon:   reconWorker,
		IntentKindExploit: exploitWorker,
		IntentKindAudit:   exploitWorker,
	}, fallback: exploitWorker}
	// Async enrichment (roadmap v2): every host the recon passes discover
	// gets a DNS + light-HTTP fact harvest off the critical path. The
	// campaign context ends the drain - nothing writes after teardown.
	enricher := enrich.New(campaignGraph, taskID)
	go enricher.Run(ctx)
	reconWorker.Enrich = enricher

	eng, err = NewWithDeps(cfg, Deps{
		Graph:    campaignGraph,
		Queue:    queue,
		Planner:  planner,
		Workers:  []Worker{worker},
		Steers:   steers,
		Findings: rc.Findings,
		// The planner reads findings; without this it plans blind and a
		// satisfied goal never stops the run.
		FindingsForPlanner: findingsForPlanner,
		CanResume: func(in *core.Intent) bool {
			return exploiter.HasTranscript(exploitWorker.transcriptPath(in.TaskID, in.ID))
		},
		Cleanup: runner.CloseEgress,
		// Terminal scan-row completion: the v2 task id is its scan id, and
		// the Export screen only offers completed scans. Without this an
		// exploit-only campaign never flipped the row out of "running".
		OnTerminal: func(status core.TaskStatus) {
			if st := scanStatusForTask(status); st != "" {
				_ = rc.Store.FinishScan(taskID, st)
			}
			// Skill distillation (Phase 5.1): the campaign's earned
			// knowledge becomes a pack the NEXT campaign against this
			// target inherits. Program-computed from the ledger, the
			// evidence store and the frontier; a failure is logged, never
			// fatal - the campaign already finished.
			distillCampaign(taskID, rc, campaignGraph, queue, frontier)
		},
		// The operator's live egress handle: revoke/widen decisions hit
		// the boundary that is actually running this campaign.
		Egress: runner,
		// The coverage ledger: intents register cells, completion closes
		// them, the operator waives stuck ones.
		Coverage: NewCoverage(),
		// The frontier matrix (Phase 3.3): target-shaped coverage cells
		// seeded by intents, closed by evidence, waived by the operator;
		// a finish with open cells bounces once to the planner.
		Frontier: frontier,
		// Campaign notifications: loop pauses and terminal states ride out
		// to the operator's webhook (wired by the console/CLI caller).
		OnEvent: rc.OnEvent,
		// OOB poll loop (Phase 2.1): the engine polls the canaries the
		// passes register against this listener.
		OOB: rc.OOB,
		// Egress-denial feedback (Phase 2.2): the engine tails the task's
		// egress audit file and turns fresh deny lines into per-host facts
		// the planner reads as SSRF leads / refused injections. No
		// boundary (open posture, not yet up) = no seam, no facts.
		EgressDenials: egressDenialsFor(runner),
		// The canonical assessment graph: attempts, evidence, findings,
		// hypotheses and derived coverage - the chassis's record of truth
		// the planner reads and the read API serves.
		Knowledge: knowledgeSvc,
		// Campaign checkpoint manifests (Phase 4): written at safe
		// committed boundaries, validated on resume; the canonical record
		// always wins. Nil on memory-only runs (nothing survives the
		// process there).
		Checkpoints: checkpoints,
		// Round-0 goal decomposition (goal decomposition stage): the LLM
		// planner splits the task goal into its final deliverables before
		// the first planning turn, so the split fans out on the Surface and
		// the worker pool runs independent directions in parallel. C8: the
		// decomposer is PINNED to the operator's starred profile - no
		// failover. Decomposition determines every downstream intent, and
		// the worst place to silently downgrade is the decision everything
		// else inherits; a failed pinned call fails closed with a card.
		GoalSplitter: func(ctx context.Context, task *core.Task) ([]*core.Goal, error) {
			if lp, ok := planner.(*LLMPlanner); ok {
				if cm, ok := rc.Model.(*llmpool.ChainModel); ok {
					lp.SplitModel = patient(cm.Primary())
				}
				return lp.SplitGoal(ctx, task)
			}
			return nil, nil
		},
		// The same pinned profile revisits the split on material change. The
		// campaign already has a plan, so an outage here does not hold it up.
		GoalResplitter: func(ctx context.Context, task *core.Task, in GoalReplan) ([]*core.Goal, error) {
			if lp, ok := planner.(*LLMPlanner); ok {
				return lp.ResplitGoal(llm.WithoutWait(ctx), task, in)
			}
			return nil, nil
		},
	})
	if err != nil {
		return nil, nil, err
	}
	// Canary registration (Phase 2.1): every canary a pass generates is
	// handed to the engine's poll loop under its intent id, so a callback
	// that lands mid-campaign becomes a planner-waking fact. The worker is
	// a pointer captured by the dispatcher, so wiring it after engine
	// creation is safe: workers only run once Run starts.
	if rc.OOB != nil {
		exploitWorker.RegisterCanary = eng.registerOOBCanary
	}
	exploitWorker.OnProven = eng.noteProven
	// Terminal-state teardown is the engine's job from here on.
	boundaryOwnedByEngine = true

	task := &core.Task{
		ID: taskID, Target: rc.Target,
		Goal:      orDefault(rc.Goal, "assess "+rc.Target),
		Mode:      orDefault(rc.Mode, "v2"),
		Status:    core.TaskRunning,
		CompanyID: strings.TrimSpace(rc.CompanyID),
	}
	return eng, task, nil
}

// egressDenialsFor wires the audit-tail seam when the task's egress
// boundary is enforced (its audit file exists by then); nil when there is
// no boundary to read - an open posture has nothing denied.
func egressDenialsFor(runner *sandbox.PolicyRunner) func() []egress.AuditEntry {
	if runner == nil {
		return nil
	}
	path := runner.EgressAuditPath()
	if path == "" {
		return nil
	}
	sidecar, host := egressAuditTail(path), egressAuditTail(egress.HostAuditPath(path))
	return func() []egress.AuditEntry { return append(sidecar(), host()...) }
}

// scanStatusForTask maps the engine's terminal status onto the scan row's
// status vocabulary ("" = not terminal, leave the row alone). A campaign
// that ended (goal proved, budget floor, error, cancel) is a finished scan
// the report/export surfaces can render.
func scanStatusForTask(status core.TaskStatus) string {
	switch status {
	case core.TaskDone:
		return "completed"
	case core.TaskFailed:
		return "failed"
	case core.TaskCancelled:
		return "cancelled"
	default:
		return ""
	}
}

func orDefault(s, def string) string {
	if strings.TrimSpace(s) == "" {
		return def
	}
	return s
}

// plannerFindingsFrom merges the evidence store's and the relational scan's
// findings into one list, proven and most severe first. Passes write a finding
// to both stores, so a claim found in both is one entry: the evidence row,
// unless only the scan row is proven. The list is complete; whoever renders it
// bounds it with topFindings. Store read errors degrade to "whatever the other
// store returned" - a planner turn is best-effort.
func plannerFindingsFrom(evs []evidence.Finding, sfs []storage.Finding) []FindingBrief {
	var out []FindingBrief
	at := map[string]int{} // claim -> index in out
	add := func(asset string, b FindingBrief) {
		claim := strings.ToLower(strings.TrimSpace(b.Title)) + "\n" + strings.TrimSpace(asset)
		i, known := at[claim]
		switch {
		case !known:
			at[claim] = len(out)
			out = append(out, b)
		case b.proven() && !out[i].proven():
			out[i] = b
		}
	}
	for _, f := range evs {
		asset := f.URL
		if asset == "" {
			asset = f.Module
		}
		add(f.URL, FindingBrief{Title: f.Title, Severity: string(f.Severity),
			Asset: asset, Status: string(f.Verdict), Source: "evidence"})
	}
	for _, f := range sfs {
		add(f.Asset, FindingBrief{Title: f.Title, Severity: string(f.Severity),
			Asset: f.Asset, Status: string(f.Verdict), Source: "scan"})
	}
	sort.SliceStable(out, func(i, j int) bool {
		if a, b := severityRank(out[i].Severity), severityRank(out[j].Severity); a != b {
			return a < b
		}
		// Proven first, so topFindings never hides one behind suspicions.
		return out[i].proven() && !out[j].proven()
	})
	return out
}

// findingsShown bounds the findings a prompt lists.
const findingsShown = 16

// topFindings returns the findings a prompt lists, and how many it leaves out.
func topFindings(all []FindingBrief) (shown []FindingBrief, more int) {
	if len(all) <= findingsShown {
		return all, 0
	}
	return all[:findingsShown], len(all) - findingsShown
}

// dispatchWorker routes one intent to its kind's worker. The engine's
// round-robin is per-turn, not per-intent - this is the per-intent
// selection point.
type dispatchWorker struct {
	byKind   map[string]Worker
	fallback Worker
}

func (d *dispatchWorker) Act(ctx context.Context, work *WorkContext) (Action, error) {
	if w, ok := d.byKind[kindOf(*work.Intent)]; ok {
		return w.Act(ctx, work)
	}
	return d.fallback.Act(ctx, work)
}

func orDur(d, def time.Duration) time.Duration {
	if d <= 0 {
		return def
	}
	return d
}

// networkPolicyFor derives the in-process tools' outbound rules from the same
// inputs as the sandbox allowlist. With a scope file, everything it lists is
// operator-named. Without one only the target is: its subdomains may receive
// the session, but one that resolves into private space is not trusted.
func networkPolicyFor(rc RuntimeConfig, allowlist []string, auditPath string) tools.NetPolicy {
	named := rc.EgressAllow
	if named == nil && len(allowlist) > 0 {
		named = allowlist[:1]
	}
	return tools.NetPolicy{Named: named, Session: allowlist, AuditPath: auditPath}
}

func sanitizeTaskID(id string) string {
	var b []rune
	for _, r := range id {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
			b = append(b, r)
		default:
			b = append(b, '_')
		}
	}
	return string(b)
}

// compile-time check: the runtime model satisfies the exploiter's chat
// transport (llm.ChatClient does).
var _ exploiter.ChatModel = (llm.ChatClient)(nil)
