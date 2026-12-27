package cli

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/IloveSinigang666/zerqon/internal/llm"
	"github.com/IloveSinigang666/zerqon/internal/orchestrator"
	"github.com/IloveSinigang666/zerqon/internal/sandbox"
	"github.com/IloveSinigang666/zerqon/internal/tools"
)

// checkEngine validates --engine. v2 is live since the v2-runtime stage 1:
// the orchestrator drives a campaign (AI planner + worker team) with the
// same pipeline and sandbox as every other tier.
func checkEngine(raw string) error {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "v1", "v2":
		return nil
	default:
		return fmt.Errorf("unknown --engine %q (want v1 or v2)", raw)
	}
}

func init() {
	scanCmd.Flags().StringVar(&v2Opts.planner, "planner", "auto", "v2 engine planner: llm|auto (the campaign is AI-planned; there is no deterministic mode)")
	scanCmd.Flags().Int64Var(&v2Opts.budget, "v2-budget", 0, "v2 task token budget (0 = 2M default; local models re-count prompts per turn, so raise this for long campaigns)")
	scanCmd.Flags().BoolVar(&v2Opts.turbo, "turbo", false, "v2: auto-accept interaction ask-rules (recorded as decided_by=turbo; deny rules still deny)")
	scanCmd.Flags().BoolVar(&v2Opts.allowWrites, "v2-allow-writes", false, "v2: unlock risk:write/destructive tools (bash, sqli, xss_scan...) - the policy pipeline, approvals and sandbox still gate every call")
	scanCmd.Flags().IntVar(&v2Opts.goalAttempts, "v2-goal-attempts", 0, "v2: stop after N consecutive goal-directed passes with no new findings (0 = default 5, -1 = unlimited)")
}

// v2Opts holds the v2-runtime flags (separate from scanOptions so the v1
// flag set stays untouched).
var v2Opts struct {
	planner      string
	budget       int64
	turbo        bool
	allowWrites  bool
	goalAttempts int
}

// runEngineV2 runs one autonomous campaign through the orchestrator.
func runEngineV2(target string, opts *scanOptions) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	cfg, err := llm.Resolve()
	if err != nil {
		return err
	}
	cfg.Normalize()
	if !cfg.Enabled {
		return fmt.Errorf("engine v2 needs a model - enable it in Settings → Local AI, or set ZERQON_LLM_ENABLED=1")
	}
	model, err := llm.New(cfg)
	if err != nil {
		return fmt.Errorf("llm: %w", err)
	}
	if err := model.Health(ctx); err != nil {
		return fmt.Errorf("llm health: %w", err)
	}

	st, err := openStore()
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()

	var session *tools.SessionCreds
	if strings.TrimSpace(opts.authCookie) != "" {
		// v1 scan flags double as session flags for v2 runs.
		s := &tools.SessionCreds{CookieA: strings.TrimSpace(opts.authCookie)}
		if strings.TrimSpace(opts.authCookieB) != "" {
			s.CookieB = strings.TrimSpace(opts.authCookieB)
		}
		session = s
	}

	eng, task, err := orchestrator.BuildRuntime(ctx, orchestrator.RuntimeConfig{
		Target:       target,
		Goal:         "assess " + target,
		Mode:         opts.mode,
		Store:        st,
		Model:        model,
		Session:      session,
		PlannerMode:  strings.TrimSpace(v2Opts.planner),
		Budget:       v2Opts.budget,
		Turbo:        v2Opts.turbo,
		AllowWrites:  v2Opts.allowWrites,
		GoalAttempts: v2Opts.goalAttempts,
	})
	if err != nil {
		return err
	}

	fmt.Printf("engine v2: task=%s target=%s planner=ai worker=exploiter net=%s turbo=%v allow_writes=%v\n",
		task.ID, task.Target, sandbox.WorkerNetFromEnv(), v2Opts.turbo, v2Opts.allowWrites)
	if err := eng.Run(ctx, task); err != nil {
		return err
	}

	// Findings summary + report pointer (same store as v1).
	finds, ferr := st.ListFindings(task.ID)
	if ferr == nil {
		fmt.Printf("\nengine v2 complete: %d finding(s) for task %s\n", len(finds), task.ID)
	}
	fmt.Printf("report: zerqon report --scan-id %s --format html\n", task.ID)
	return nil
}
