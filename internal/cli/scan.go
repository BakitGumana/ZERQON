package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/BakitGumana/zerqon/internal/brain"

	"github.com/spf13/cobra"

	"github.com/BakitGumana/zerqon/internal/analyst"
	"github.com/BakitGumana/zerqon/internal/core"
	"github.com/BakitGumana/zerqon/internal/detection"
	"github.com/BakitGumana/zerqon/internal/engine"
	"github.com/BakitGumana/zerqon/internal/httpclient"
	"github.com/BakitGumana/zerqon/internal/llm"
	"github.com/BakitGumana/zerqon/internal/notify"
	"github.com/BakitGumana/zerqon/internal/oob"
	"github.com/BakitGumana/zerqon/internal/storage"
	"github.com/BakitGumana/zerqon/internal/templates"
)

type scanOptions struct {
	mode             string
	engine           string // v1 (classic scanner) | v2 (autonomous campaign)
	rate             float64
	concurrency      int
	timeout          float64
	maxRequests      int
	proxy            string
	proxyPool        []string
	modules          []string
	output           string
	format           string
	failOn           string // CI mode: exit non-zero when a finding reaches this severity (none|low|medium|high|critical)
	notifyWebhook    string
	notifyKind       string
	enforceScope     bool // opt-in host confinement (--enforce-scope)
	wafEvasion       bool
	autoBackoff      bool
	captchaAction    string
	randomizeHeaders bool
	rotateReferer    bool
	humanTiming      bool
	payloadEncoding  string
	wafAdapt         bool
	paramPollution   bool
	normalizePaths   bool
	rotateProtocol   bool
	chunked          bool
	padRequests      bool
	tlsRotate        bool
	doh              string
	oobDomain        string
	oobListen        string
	authEnabled      bool
	authCookie       string
	authCookieB      string // second role's cookie (multi-role A/B)
	authLoginURL     string
	authUser         string
	authPass         string
	workspace        string // workspace id or name (Session 3a)
	kevFeed          string // opt-in CISA KEV catalog URL
	dryRun           bool   // v4: plan only, zero requests (H-106)
	recallMode       bool   // v4: paranoid profile, recall over precision (H-17)
	noEgress         bool   // v4: transport-level egress hard switch (H-48)

	// advisory local AI (phase 1): post-scan review of stored evidence
	llm         bool
	noLLM       bool
	llmDeep     bool
	llmURL      string
	llmModel    string
	llmFeatures string
	llmTimeout  int
	llmBudget   int
}

var scanCmd = &cobra.Command{
	Use:   "scan <target>",
	Short: "Run a vulnerability scan against an authorised target",
	Args:  cobra.ExactArgs(1),
	RunE:  runScan,
}

var reconCmd = &cobra.Command{
	Use:   "recon <target>",
	Short: "Passive reconnaissance only (no active probing)",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		// recon is passive by definition (the shared flag default is "safe")
		reconOpts.mode = "passive"
		return executeScan(args[0], &reconOpts)
	},
}

var roastCmd = &cobra.Command{
	Use:   "roast <target>",
	Short: "Full recon + aggressive assessment (authorized targets only)",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		roastOpts.mode = "roast" // roast always runs the full pipeline
		return executeScan(args[0], &roastOpts)
	},
}

func init() {
	addCommonScanFlags(scanCmd, &scanOpts)
	addCommonScanFlags(roastCmd, &roastOpts)
	// recon shares the scan flags and their tuning defaults - without this
	// its options struct stayed zero-valued and every run failed validation
	addCommonScanFlags(reconCmd, &reconOpts)
	rootCmd.AddCommand(scanCmd, reconCmd, roastCmd)
}

var scanOpts scanOptions
var roastOpts scanOptions
var reconOpts scanOptions

func runScan(cmd *cobra.Command, args []string) error {
	if !strings.EqualFold(strings.TrimSpace(scanOpts.engine), "v2") {
		if err := checkV2OnlyFlags(cmd); err != nil {
			return err
		}
	}
	return executeScan(args[0], &scanOpts)
}

func executeScan(target string, opts *scanOptions) error {
	if err := checkEngine(opts.engine); err != nil {
		return err
	}
	// v2 runtime: the orchestrator drives the campaign - AI planner (the
	// model is the only decision maker), exploiter worker, same pipeline
	// and sandbox as every other tier. Model config is required; findings
	// and the report flow through the normal store.
	if strings.EqualFold(strings.TrimSpace(opts.engine), "v2") {
		return runEngineV2(target, opts)
	}
	settings := core.DefaultSettings()
	settings.Target = target
	settings.Mode = core.Mode(opts.mode)
	settings.Rate = opts.rate
	settings.Concurrency = opts.concurrency
	settings.Timeout = opts.timeout
	settings.MaxRequests = opts.maxRequests
	settings.Proxy = opts.proxy
	settings.ProxyPool = opts.proxyPool
	settings.WAFEvasion = opts.wafEvasion
	settings.AutoBackoff = opts.autoBackoff
	settings.CaptchaAction = opts.captchaAction
	settings.RandomizeHeaders = opts.randomizeHeaders
	settings.RotateReferer = opts.rotateReferer
	settings.HumanTiming = opts.humanTiming
	settings.PayloadEncoding = opts.payloadEncoding
	settings.WAFAdapt = opts.wafAdapt
	settings.ParamPollution = opts.paramPollution
	settings.NormalizePaths = opts.normalizePaths
	settings.RotateProtocol = opts.rotateProtocol
	settings.Chunked = opts.chunked
	settings.PadRequests = opts.padRequests
	settings.TLSRotate = opts.tlsRotate
	settings.DoH = opts.doh
	settings.OOBDomain = opts.oobDomain
	settings.OOBListen = opts.oobListen
	settings.AuthEnabled = opts.authEnabled
	settings.AuthCookie = opts.authCookie
	settings.AuthCookieB = strings.TrimSpace(opts.authCookieB)
	settings.AuthLoginURL = opts.authLoginURL
	settings.AuthUsername = opts.authUser
	settings.AuthPassword = opts.authPass
	settings.Modules = opts.modules
	settings.EnforceScope = opts.enforceScope
	settings.Runner = "cli"
	settings.KEVFeed = strings.TrimSpace(opts.kevFeed)
	settings.RecallMode = opts.recallMode
	// v4 G5 (H-48): --no-egress is the transport-level hard switch. Every
	// egress-capable layer refuses to dial when it is set.
	if opts.noEgress {
		settings.NoEgress = true
		if opts.llm || !opts.noLLM {
			opts.llm = false
			opts.noLLM = true
		}
		if opts.notifyWebhook != "" {
			fmt.Println("--no-egress: notification webhook suppressed")
			opts.notifyWebhook = ""
		}
		if opts.kevFeed != "" {
			fmt.Println("--no-egress: KEV feed fetch suppressed")
			opts.kevFeed = ""
		}
		if opts.oobDomain != "" {
			fmt.Println("--no-egress: OOB listener suppressed (dial-out refused)")
			opts.oobDomain = ""
		}
		if opts.llmFeatures != "" {
			fmt.Println("--no-egress: LLM feature passes suppressed")
			opts.llmFeatures = ""
		}
		fmt.Println("--no-egress: transport-level egress disabled (scan traffic only)")
	}
	if err := settings.Valid(); err != nil {
		return err
	}

	// v4 --dry-run (H-106): the full plan, ZERO requests. The answer to
	// "what will this scan do" before a single packet leaves the machine.
	// Sits after settings validation so the plan reflects the real flags.
	if opts.dryRun {
		registry := engine.DefaultRegistry()
		if tmpls, _ := templates.Load(templates.DefaultDirs()...); len(tmpls) > 0 {
			for _, t := range tmpls {
				registry = append(registry, templates.TemplateModule{T: t})
			}
		}
		return printDryRun(&settings, registry)
	}

	httpClient, err := httpclient.New(&settings)
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	bus := &core.EventBus{}
	go drainProgress(bus)

	// dead-target fast-fail: stop the scan when the port is gone
	httpClient.OnUnreachable = func() {
		fmt.Println("\ntarget unreachable - ending scan early (10 consecutive connection failures)")
		stop()
	}

	st, err := openStore()
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()

	// workspace resolution (Session 3a): --workspace accepts an id or a
	// name; its asset-value context rides along for impact economics
	if wsRef := strings.TrimSpace(opts.workspace); wsRef != "" {
		ws, werr := resolveWorkspace(st, wsRef)
		if werr != nil {
			return werr
		}
		settings.WorkspaceID = ws.ID
		settings.AssetContext = ws.AssetContext
		fmt.Printf("workspace: %s", ws.Name)
		if settings.AssetContext != "" {
			fmt.Printf(" - asset context applied for impact phrasing")
		}
		fmt.Println()
	}

	// Persist the scan row first so module assets have a parent row.
	pre := &core.ScanResult{ID: newScanID(), Target: settings.Target, Mode: string(settings.Mode), Status: "running",
		WorkspaceID: settings.WorkspaceID,
		Settings:    map[string]string{"runner": settings.Runner}}
	if err := st.CreateScan(pre); err != nil {
		return fmt.Errorf("saving scan: %w", err)
	}

	// persist progress + heartbeat while the scan runs (History stays truthful)
	go core.WatchRequests(ctx, bus, 10*time.Second, func(n int64) {
		_ = st.UpdateScanRequests(pre.ID, n)
	})

	// user templates from the default dirs join the registry
	registry := engine.DefaultRegistry()
	if tmpls, _ := templates.Load(templates.DefaultDirs()...); len(tmpls) > 0 {
		for _, t := range tmpls {
			registry = append(registry, templates.TemplateModule{T: t})
		}
		fmt.Printf("loaded %d user templates\n", len(tmpls))
	}

	// out-of-band listener for the OOB modules
	var oobListener *oob.Listener
	if settings.OOBDomain != "" {
		addr := settings.OOBListen
		if addr == "" {
			addr = "127.0.0.1:8943"
		}
		oobListener = oob.New(addr)
		oobListener.Domain = settings.OOBDomain
		if err := oobListener.Start(); err != nil {
			fmt.Printf("oob listener unavailable: %v\n", err)
			oobListener = nil
		} else {
			defer oobListener.Close()
		}
	}

	var chainMu sync.Mutex
	var chainInput []core.Finding
	eng := &core.Engine{
		Registry:     registry,
		OOB:          oobListener,
		Bus:          bus,
		Client:       httpClient,
		Brain:        brain.Profiler{},
		ProfileStore: st,
		ReasonStore:  st,
		Finder: &detection.Sink{ // Phase 1: full verification pipeline
			Store:        st,
			ScanID:       pre.ID,
			Bus:          bus,
			VerifyRounds: settings.VerifyRounds,
			RecallMode:   settings.RecallMode,
			Triage:       st,
			OnFinding: func(f *core.Finding) {
				chainMu.Lock()
				chainInput = append(chainInput, *f)
				chainMu.Unlock()
			},
		},
		Assets: &storeAssetSink{store: st, scanID: pre.ID},
	}
	eng.ScanID = pre.ID

	// scope: redirects confine to the target only when the operator opted
	// in (--enforce-scope); by default the allowlist is inert
	if sc, serr := core.NewScope(settings.Target, false, settings.EnforceScope); serr == nil {
		httpClient.SetScope(sc)
	}

	renderer, werr := warmCLITargetSession(ctx, httpClient, &settings, st, pre.ID)
	if werr != nil {
		return werr
	}
	if rc, ok := renderer.(interface{ Close() }); ok {
		defer rc.Close()
	}
	// renders checkpoint-walled fetches (nil = HTTP-only)
	eng.Browser = renderer

	// authenticated testing (CLI): establish the session before modules run
	if settings.AuthEnabled {
		authCtx, authCancel := context.WithTimeout(ctx, 45*time.Second)
		eng.Auth = httpClient.Authenticate(authCtx)
		authCancel()
		fmt.Printf("auth: %s\n", eng.Auth.Notes)
	}

	result, err := eng.Run(ctx, &settings)
	if err != nil {
		_ = st.FinishScan(pre.ID, "failed")
		return err
	}

	// chaining engine: correlate verified findings into breach narratives
	chainMu.Lock()
	collected := chainInput
	chainMu.Unlock()
	profile, _ := st.GetProfile(pre.ID)
	if cands := detection.ChainFindings(detection.ChainInput{
		Findings:     collected,
		Profile:      profile,
		Requests:     result.Requests,
		AssetContext: settings.AssetContext,
	}); len(cands) > 0 {
		scope, serr := core.NewScope(settings.Target, false, settings.EnforceScope)
		if serr == nil {
			mcChain := core.NewModuleContext("chaining", &settings, scope, bus, core.NewScanShared(), httpClient, eng.Finder, nil)
			fmt.Printf("chaining: %d breach narrative(s) correlated\n", len(cands))
			for i := range cands {
				_ = mcChain.AddFinding(ctx, &cands[i])
			}
		}
	}
	_ = st.UpdateScanRequests(pre.ID, result.Requests)
	// module coverage (Session 8): persist the engine's per-module outcome
	// map for CLI scans too - parity with the web runner, so the report's
	// coverage section works no matter which runner started the scan
	if _, hasCoverage := result.Settings["coverage"]; hasCoverage {
		_ = st.UpdateScanMetadata(pre.ID, result.Settings)
	}
	// v4 C (H-16): the stage waterfall - why candidates were declined,
	// published as an event, stored in scan metadata (History rendering),
	// and printed with the summary
	if sink, ok := eng.Finder.(*detection.Sink); ok {
		sink.PublishKillCounters()
		if kills := sink.KillCounters(); len(kills) > 0 {
			if b, jerr := json.Marshal(kills); jerr == nil {
				_ = st.UpdateScanMetadata(pre.ID, map[string]string{"stage_waterfall": string(b)})
			}
		}
	}
	if err := st.FinishScan(result.ID, result.Status); err != nil {
		return err
	}

	// advisory local-AI triage (phase 1): strictly post-scan, bounded by
	// the config timeout/budget, and never affects the scan result
	if cfg := resolvedLLMConfig(opts); cfg.Enabled {
		runAnalystCLI(ctx, st, pre.ID, cfg, opts.llmDeep)
	}

	printSummary(result, st)

	// CI gate: non-zero exit when a finding reaches the --fail-on severity
	if opts.failOn != "" && opts.failOn != "none" {
		fs, ferr := st.ListFindings(pre.ID)
		if ferr != nil {
			return ferr
		}
		if hitsFailOn(fs, opts.failOn) {
			fmt.Fprintf(os.Stderr, "CI gate: findings at or above %s severity - failing the build (use --fail-on none to disable)\n", opts.failOn)
			os.Exit(2)
		}
	}

	// webhook notification (best-effort; never affects the exit path)
	if opts.notifyWebhook != "" {
		counts, _ := st.CountFindings(pre.ID)
		sum := notify.Summary{Event: "scan_finish", Target: result.Target, Status: result.Status, Counts: counts, Risk: storage.RiskScore(counts)}
		if err := notify.Fire(opts.notifyWebhook, opts.notifyKind, sum); err != nil {
			fmt.Fprintf(os.Stderr, "notification failed: %v\n", err)
		}
	}
	return nil
}

// resolvedLLMConfig builds the effective local-AI config for this scan:
// defaults < llm.json < ZERQON_LLM_* env < these CLI flags. --no-llm wins
// over everything, --llm forces it on.
func resolvedLLMConfig(opts *scanOptions) llm.Config {
	cfg, err := llm.Resolve()
	if err != nil {
		// a broken config file must never break a scan; fall back to off
		cfg = llm.DefaultConfig()
	}
	if opts.llm {
		cfg.Enabled = true
	}
	if opts.noLLM {
		cfg.Enabled = false
	}
	if opts.llmURL != "" {
		cfg.BaseURL = opts.llmURL
	}
	if opts.llmModel != "" {
		cfg.Model = opts.llmModel
	}
	if opts.llmFeatures != "" {
		setFeatures(&cfg.Features, strings.Split(opts.llmFeatures, ","))
	}
	if opts.llmTimeout > 0 {
		cfg.TimeoutSec = opts.llmTimeout
	}
	if opts.llmBudget > 0 {
		cfg.BudgetTokens = opts.llmBudget
	}
	cfg.Normalize()
	return cfg
}

// runAnalystCLI runs the post-scan advisory pass and prints one honest
// summary line. Failures are reported, never fatal.
func runAnalystCLI(ctx context.Context, st *storage.Store, scanID string, cfg llm.Config, deep bool) {
	if !cfg.EnabledFor("triage") && !deep {
		return
	}
	a, err := analyst.NewFromConfig(st, cfg)
	if err != nil {
		fmt.Printf("local AI: unavailable (%v) - scan result unaffected\n", err)
		return
	}
	verb := "reviewing"
	if deep {
		verb = "deep-reviewing"
	}
	fmt.Printf("local AI: %s stored findings with %s (advisory only)\n", verb, a.Model())
	res, err := a.Review(ctx, scanID, analyst.Options{Deep: deep, Force: deep})
	if err != nil {
		fmt.Printf("local AI: %v - scan result unaffected\n", err)
		return
	}
	fmt.Printf("local AI: %d analyzed, %d skipped, %d failed, %d tokens", res.Analyzed, res.Skipped, res.Failed, res.Tokens)
	if res.Stopped != "" {
		fmt.Printf(" (stopped: %s)", res.Stopped)
	}
	fmt.Println()
	for _, e := range res.Errors {
		fmt.Printf("  ! %s\n", e)
	}
}

// hitsFailOn reports whether any finding reaches the fail-on severity.
func hitsFailOn(findings []storage.Finding, failOn string) bool {
	rank := map[string]int{"info": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}
	threshold, ok := rank[strings.ToLower(failOn)]
	if !ok {
		return false
	}
	for _, f := range findings {
		if rank[string(f.Severity)] >= threshold {
			return true
		}
	}
	return false
}

// drainProgress prints live module events to stderr until the bus closes.
func drainProgress(bus *core.EventBus) {
	ch := bus.Subscribe(256)
	for ev := range ch {
		switch ev.Kind {
		case core.EventModuleStart:
			fmt.Fprintf(os.Stderr, "  ▶ %-16s running\n", ev.Module)
		case core.EventModuleDone:
			fmt.Fprintf(os.Stderr, "  ✔ %-16s done\n", ev.Module)
		case core.EventModuleError:
			fmt.Fprintf(os.Stderr, "  ✖ %-16s error: %s\n", ev.Module, ev.Message)
		case core.EventProgress:
			fmt.Fprintf(os.Stderr, "  · %s\n", ev.Message)
		}
	}
}

// resolveWorkspace finds a workspace by exact id first, then by
// case-insensitive name (Session 3a).
func resolveWorkspace(st *storage.Store, ref string) (*storage.Workspace, error) {
	if ws, err := st.GetWorkspace(ref); err == nil && ws != nil {
		return ws, nil
	}
	wss, err := st.ListWorkspaces()
	if err != nil {
		return nil, err
	}
	for i := range wss {
		if strings.EqualFold(wss[i].Name, ref) {
			return &wss[i], nil
		}
	}
	return nil, fmt.Errorf("workspace %q not found (create one in the console Settings)", ref)
}

// printDryRun (v4, H-106): the scan plan without a single request. Same
// module selection the engine will apply, the verification posture, and
// the budget - so "what will this scan do" is answerable in advance.
func printDryRun(settings *core.ScanSettings, registry []core.Module) error {
	planned := engine.Plan(settings, registry)
	fmt.Printf("ZERQON scan plan (dry-run, ZERO requests will be sent)\n")
	fmt.Printf("  target:        %s\n", settings.Target)
	fmt.Printf("  mode:          %s", settings.Mode)
	if settings.Mission != "" {
		fmt.Printf(" (mission: %s)", settings.Mission)
	}
	fmt.Println()
	fmt.Printf("  budget:        %d requests max, rate %.1f/s, concurrency %d, max pages %d\n",
		settings.MaxRequests, settings.Rate, settings.Concurrency, settings.MaxPages)
	fmt.Printf("  verification:  %d reproducibility round(s)", settings.VerifyRounds)
	if settings.RecallMode {
		fmt.Printf(" | RECALL MODE (paranoid): declined candidates surface as filtered")
	}
	fmt.Println()
	if settings.EnforceScope {
		fmt.Printf("  scope:         ENFORCED (allow %v, deny %v)\n", settings.ScopeAllow, settings.ScopeDeny)
	} else {
		fmt.Printf("  scope:         opt-in confinement OFF (operator owns the target list)\n")
	}
	fmt.Printf("  modules:       %d\n\n", len(planned))
	phase := -1
	for _, pm := range planned {
		if pm.Phase != phase {
			phase = pm.Phase
			fmt.Printf("  phase %d:\n", phase)
		}
		checks := ""
		if pm.Checks > 0 {
			checks = fmt.Sprintf(" (%d checks)", pm.Checks)
		}
		fmt.Printf("    %-16s %-8s min=%-10s%s\n", pm.Name, pm.Category, pm.MinMode, checks)
		if pm.Summary != "" {
			fmt.Printf("      %s\n", pm.Summary)
		}
	}
	if len(settings.Modules) > 0 {
		fmt.Printf("\n  module filter: %v\n", settings.Modules)
	}
	fmt.Println("\nno requests were sent (dry-run)")
	return nil
}
