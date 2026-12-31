package cli

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/BakitGumana/zerqon/internal/auth"
	"github.com/BakitGumana/zerqon/internal/core"
	"github.com/BakitGumana/zerqon/internal/llm"
	"github.com/BakitGumana/zerqon/internal/llmpool"
	"github.com/BakitGumana/zerqon/internal/oob"
	"github.com/BakitGumana/zerqon/internal/orchestrator"
	"github.com/BakitGumana/zerqon/internal/policy"
	"github.com/BakitGumana/zerqon/internal/sandbox"
	"github.com/BakitGumana/zerqon/internal/storage"
	"github.com/BakitGumana/zerqon/internal/tools"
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
	// OOB (Phase 2.1): the v1 --oob-domain flag also serves v2 campaigns -
	// fresh callbacks become planner-waking facts mid-campaign.
	if f := scanCmd.Flags().Lookup("oob-domain"); f != nil {
		f.Usage += " (v1 scans AND v2 campaigns: v2 hits wake the planner)"
	}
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

	inputs, err := loadCampaignInputs(target, campaignInputFlags, time.Now())
	if err != nil {
		return err
	}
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

	// Failover chain (Phase 4.4): when the console's profile registry has
	// profiles, the campaign rides the SAME chain the chat screen uses -
	// the ACTIVE profile first, the rest as per-request failover. A down
	// profile no longer fails the planner; only every profile down does
	// (the planner's 3-strike remains the honest last resort across the
	// pool). The llm.json model is the fallback for installs without
	// profiles (the registry is PostgreSQL-only, exactly like the console).
	if st.IsPostgres() {
		if key, kerr := auth.LoadOrCreateKey(auth.DefaultKeysDir()); kerr == nil {
			if sealer, serr := auth.NewSecretsStore(st.SQL(), key); serr == nil {
				profiles := storage.NewLLMProfilePostgresStore(st.SQL(), sealer)
				if pool, perr := llmpool.FromProfileStore(ctx, profiles); perr == nil {
					chain := llmpool.NewChainModel(pool)
					if herr := chain.Health(ctx); herr == nil {
						model = chain
					} else {
						fmt.Printf("engine v2: profile chain unhealthy (%v) - using llm.json model %s\n", herr, model.Model())
					}
				}
			}
		}
	}

	session := inputs.session // from --import; explicit flags win below
	if strings.TrimSpace(opts.authCookie) != "" {
		// v1 scan flags double as session flags for v2 runs.
		s := &tools.SessionCreds{CookieA: strings.TrimSpace(opts.authCookie)}
		if strings.TrimSpace(opts.authCookieB) != "" {
			s.CookieB = strings.TrimSpace(opts.authCookieB)
		}
		session = s
	}

	// Out-of-band listener for this campaign (Phase 2.1, same pattern as
	// the v1 scan path): --oob-domain names the wildcard domain resolving
	// to this machine; passes generate canaries, poll in-loop, and the
	// engine's ticker records fresh hits as planner-waking facts. A port
	// that will not bind degrades to no OOB - the campaign continues.
	var oobRec core.OOBRecorder
	if strings.TrimSpace(opts.oobDomain) != "" {
		addr := opts.oobListen
		if addr == "" {
			addr = "127.0.0.1:8943"
		}
		ln := oob.New(addr)
		ln.Domain = strings.TrimSpace(opts.oobDomain)
		if err := ln.Start(); err == nil {
			oobRec = ln
			defer ln.Close()
		}
	}

	rc := orchestrator.RuntimeConfig{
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
		// OOB (Phase 2.1): fresh callbacks wake the planner mid-campaign.
		OOB:       oobRec,
		OOBDomain: strings.TrimSpace(opts.oobDomain),
		TimeBox:   inputs.timeBox,
		Briefing:  inputs.briefing,
	}
	if inputs.scope != nil {
		// The file's hosts are the only reachable hosts, for sandboxed
		// workers (egress) and in-process tools (scope gate) alike. The
		// explicit approver keeps --turbo from approving out-of-scope hosts.
		rc.EgressAllow = inputs.scope.AllowlistSeed()
		rc.Scope = policy.NewScopeGate(true, rc.EgressAllow)
		rc.Approvals = policy.NewMemoryApprovals(nil)
		fmt.Printf("scope: only %s\n", strings.Join(rc.EgressAllow, ", "))
	}
	eng, task, err := orchestrator.BuildRuntime(ctx, rc)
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
		if n, merr := inputs.rememberFindings(finds, task.ID, time.Now()); merr != nil {
			fmt.Printf("memory: not updated: %v\n", merr)
		} else if n > 0 {
			fmt.Printf("memory: %d confirmed finding(s) saved for the next campaign on %s\n", n, inputs.host)
		}
	}
	fmt.Printf("report: zerqon report --scan-id %s --format html\n", task.ID)
	return nil
}
