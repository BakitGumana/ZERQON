package bench

// The v2 campaign bench: the same ground truth (a labeled case), the same
// per-class recall/precision question - but the SUBJECT is the autonomous
// engine, not the module pipeline. `zerqon bench --engine v2` drives a full
// campaign (planner -> workers -> findings) against the case's live target
// and scores what the campaign actually recorded.
//
// Why it exists: every planner prompt change is a behavior change with no
// compiler to catch regressions. The "ran to the 2M-token budget without
// proving the goal" incident class is only visible here - recall per class,
// tokens spent, decisions taken, and whether the run ENDED for the right
// reason. A planner change that cannot show its bench numbers does not
// merge.

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/graph"
	"github.com/IloveSinigang666/zerqon/internal/knowledge"
	"github.com/IloveSinigang666/zerqon/internal/llm"
	"github.com/IloveSinigang666/zerqon/internal/orchestrator"
	"github.com/IloveSinigang666/zerqon/internal/storage"
)

// tempDir is the bench's scratch space for the campaign store.
func tempDir() (string, error) {
	return os.MkdirTemp("", "zerqon-bench-v2")
}

// CampaignOptions is one v2 bench run's configuration.
type CampaignOptions struct {
	// Planner is reserved for the future model-vs-model comparison harness.
	// The runtime is AI-only: "" and "auto"/"llm" mean the run's model;
	// anything else is an honest error (there is no deterministic planner
	// behind the AI to compare against anymore).
	Planner string        // "" | llm | auto (anything else errors)
	Budget  int64         // task token budget (0 = the runtime default 2M)
	Goal    string        // campaign goal ("" = "assess <target>")
	Timeout time.Duration // 0 = 15 minutes
	// TraceHook (optional) receives every trace the campaign writes - the
	// planner's decisions and the workers' tool calls - as they land. The
	// evaluation lab uses it to stream live model activity; it observes
	// and never influences the run.
	TraceHook func(core.Trace)
}

// CampaignReport scores one campaign against its case's labels.
type CampaignReport struct {
	Case         string  `json:"case"`
	Target       string  `json:"target"`
	Goal         string  `json:"goal"`
	Planner      string  `json:"planner"`
	Terminal     string  `json:"terminal"`
	DurationSec  float64 `json:"duration_seconds"`
	Tokens       int64   `json:"tokens"`
	Turns        int     `json:"turns"`
	Intents      int     `json:"intents"`
	PlannerCalls int     `json:"planner_decisions"`
	Findings     int     `json:"findings"`
	// Recon coverage (AI-planned recon): what the campaign MAPPED, not
	// just what it proved. Assets are the relational store's rows - the
	// recon layer's own record, agentic pass or baseline ladder alike;
	// Endpoints is the endpoint-typed slice of those.
	Assets    int     `json:"assets"`
	Endpoints int     `json:"endpoints"`
	Recall    float64 `json:"recall"`
	Precision float64 `json:"precision"`
	// GroundTruth is false when the case defines no planted labels: the
	// findings are unscored (neither recall nor precision applies).
	GroundTruth bool                `json:"ground_truth"`
	Classes     []ClassScore        `json:"classes"`
	FN          []Planted           `json:"fn_work_order"`
	FPFindings  []map[string]string `json:"fp_findings"`
	Negatives   []NegativeScore     `json:"negatives"`
}

// CampaignRun is the full artifact set of one v2 campaign run. The bench
// report is the summary; the lab's reasoning/reliability assertions read the
// canonical knowledge snapshot, traces and findings from here.
type CampaignRun struct {
	Report    *CampaignReport
	TaskID    string
	Status    string
	Terminal  string
	Goal      string
	Tokens    int64
	Turns     int
	Findings  []core.Finding
	Knowledge *knowledge.Snapshot
	Traces    []core.Trace
	// RunErr is the engine's terminal error, if any. The run artifacts are
	// still captured so the evaluation lab can score honest failures.
	RunErr string
}

// RunCampaignCase drives ONE v2 campaign against the case's target and
// scores the recorded findings. The model comes from the caller (the CLI
// resolves the operator's Local AI config; tests inject a fake).
func RunCampaignCase(ctx context.Context, c Case, opts CampaignOptions, model llm.ChatClient) (*CampaignReport, error) {
	run, err := RunCampaign(ctx, c, opts, model)
	if err != nil {
		return nil, err
	}
	if run.RunErr != "" {
		return nil, fmt.Errorf("bench: campaign run: %s", run.RunErr)
	}
	return run.Report, nil
}

// RunCampaign is RunCampaignCase plus the canonical artifacts the evaluation
// lab inspects. It never changes runtime behaviour: same BuildRuntime, same
// strict chassis, same model.
func RunCampaign(ctx context.Context, c Case, opts CampaignOptions, model llm.ChatClient) (*CampaignRun, error) {
	if model == nil {
		return nil, fmt.Errorf("bench: the v2 campaign bench needs a model (enable one under Local AI, or point ZERQON_LLM_CONFIG at a test server)")
	}
	dir, err := tempDir()
	if err != nil {
		return nil, err
	}
	st, err := storage.OpenFile(filepath.Join(dir, "bench-v2.db"))
	if err != nil {
		return nil, fmt.Errorf("bench: store: %w", err)
	}
	defer func() {
		_ = st.Close()
		_ = os.RemoveAll(dir)
	}()

	var graphStore graph.Store = graph.NewMemoryStore()
	if opts.TraceHook != nil {
		graphStore = &traceTeeStore{Store: graphStore, hook: opts.TraceHook}
	}
	gs := graph.New(graphStore)
	ks := knowledge.New(knowledge.NewMemoryStore())
	goal := strings.TrimSpace(opts.Goal)
	if goal == "" {
		goal = "assess " + c.Target
	}
	eng, task, err := orchestrator.BuildRuntime(ctx, orchestrator.RuntimeConfig{
		Target:      c.Target,
		Goal:        goal,
		Mode:        orMode(c.Mode),
		Store:       st,
		Model:       model,
		PlannerMode: opts.Planner,
		Budget:      opts.Budget,
		Graph:       gs,
		Knowledge:   ks,
		TaskID:      "bench-v2-" + c.Name,
	})
	if err != nil {
		return nil, fmt.Errorf("bench: campaign runtime: %w", err)
	}

	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 15 * time.Minute
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	start := time.Now()
	runErr := eng.Run(runCtx, task)
	duration := time.Since(start)
	runErrText := ""
	if runErr != nil {
		runErrText = runErr.Error()
	}

	// Score the RELATIONAL findings: the module ladder, the reconn chain
	// and the exploiter all record there, and the planner's brief reads the
	// same store - the campaign's detections and the case's labels speak
	// the same language.
	finds, ferr := st.ListFindings(task.ID)
	if ferr != nil {
		if runErrText != "" {
			return nil, fmt.Errorf("bench: campaign run: %s (and list findings: %v)", runErrText, ferr)
		}
		return nil, fmt.Errorf("bench: list findings: %w", ferr)
	}
	coreFinds := make([]core.Finding, 0, len(finds))
	for _, f := range finds {
		cf := f.Finding
		// ListFindings hydrates evidence rows separately from the embedded
		// core.Finding; scoring and evidence-completeness need them attached.
		cf.Evidence = f.EvidenceRows
		coreFinds = append(coreFinds, cf)
	}

	rep := &CampaignReport{
		Case:        c.Name,
		Target:      c.Target,
		Goal:        goal,
		Planner:     strings.TrimSpace(opts.Planner),
		Terminal:    string(eng.TerminalReason()),
		DurationSec: duration.Seconds(),
		Tokens:      task.TokensUsed,
		Turns:       task.TurnsUsed,
		Findings:    len(coreFinds),
	}
	rep.Intents = countIntents(gs, task.ID)
	rep.PlannerCalls = countPlannerTraces(gs, task.ID)
	sc := ScoreFindings(c, coreFinds)
	rep.GroundTruth = sc.GroundTruth
	rep.Classes = sc.Classes
	rep.FN = sc.FN
	rep.FPFindings = sc.FPFindings
	rep.Negatives = sc.Negatives
	rep.Recall = sc.Recall
	rep.Precision = sc.Precision
	// Recon coverage: the asset rows the recon layer recorded (the same
	// store - the campaign's shared record).
	if assets, aerr := st.ListAssets(task.ID); aerr == nil {
		rep.Assets = len(assets)
		for _, a := range assets {
			if a.AssetType == string(core.AssetEndpoint) {
				rep.Endpoints++
			}
		}
	}
	snap, _ := ks.Snapshot(context.Background(), task.ID)
	traces, _ := gs.Traces(context.Background(), task.ID, 500)
	return &CampaignRun{
		Report:    rep,
		TaskID:    task.ID,
		Status:    string(eng.Status()),
		Terminal:  rep.Terminal,
		Goal:      goal,
		Tokens:    rep.Tokens,
		Turns:     rep.Turns,
		Findings:  coreFinds,
		Knowledge: snap,
		Traces:    traces,
		RunErr:    runErrText,
	}, nil
}

// traceTeeStore forwards every trace to a live observer while delegating
// the rest of the store to the underlying implementation (the lab's live
// model-activity stream; observe-only).
type traceTeeStore struct {
	graph.Store
	hook func(core.Trace)
}

func (t *traceTeeStore) AddTrace(ctx context.Context, trace *core.Trace) error {
	if t.hook != nil && trace != nil {
		t.hook(*trace)
	}
	return t.Store.AddTrace(ctx, trace)
}

func countIntents(gs *graph.Service, taskID string) int {
	ov, err := gs.Overview(context.Background(), taskID)
	if err != nil {
		return 0
	}
	n := 0
	for _, node := range ov.Nodes {
		if node.Kind == core.NodeIntent {
			n++
		}
	}
	return n
}

func countPlannerTraces(gs *graph.Service, taskID string) int {
	traces, err := gs.Traces(context.Background(), taskID, 500)
	if err != nil {
		return 0
	}
	n := 0
	for _, t := range traces {
		if t.Role == "planner" {
			n++
		}
	}
	return n
}

func orMode(m string) string {
	if strings.TrimSpace(m) == "" {
		return "safe"
	}
	return m
}
