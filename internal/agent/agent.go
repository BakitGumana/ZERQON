// Package agent is the AI exploration loop (phase 6a): the model proposes
// ONE GET request at a time; a deterministic dispatcher validates it (scope,
// size, header rules, budget) and sends it through ZERQON's scoped, rate-
// limited HTTP client. The model never holds a socket and never sees more
// power than a validated probe.
//
// This package is explicitly networked — that is its whole purpose. The
// advisory analyst (internal/analyst) remains request-free by design.
// Agent discoveries are stored as suspected-grade findings for human
// confirmation; they are never verdicts.
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/httpclient"
	"github.com/IloveSinigang666/zerqon/internal/llm"
	"github.com/IloveSinigang666/zerqon/internal/oob"
	"github.com/IloveSinigang666/zerqon/internal/storage"
)

// Defaults for one agent run. All overridable at start, all capped.
const (
	DefaultMaxSteps   = 40
	HardMaxSteps      = 120
	DefaultSnippetCap = 400
	MaxDiscoveries    = 15
	// rate: an operator range, not a hardcoded ceiling (v3 C6) — the
	// politeness floor is 0.5 req/s and auto-backoff guards the rest
	DefaultRate    = 1.0
	MinAgentRate   = 0.5
	MaxAgentRate   = 10.0
)

// ErrRefused accumulates when the model keeps producing invalid probes; the
// loop stops after three in a row rather than burning budget.
var errConsecutive = errors.New("agent: three consecutive invalid probes")

// Options configures one agent run.
type Options struct {
	ScanID   string
	MaxSteps int

	// Steering (v3 C2/C6): the objective shapes the prompt (ObjectiveRef
	// lets the console edit it mid-run); depth and branch caps shape the
	// frontier (0 = per-mode defaults: survey d2/b8, deep d4/b16); Rate
	// is the operator's req/s choice (0.5–10, 0 = default 1). Resume
	// restores the last checkpointed frontier; Frontier hands in a
	// pre-built queue so the console can pin into it live.
	Mode         string // survey (default) | deep
	Rate         float64
	Objective    string
	ObjectiveRef *string
	MaxDepth     int
	BranchBudget int
	Frontier     *Frontier
	Resume       bool
	DeltaFrom    string // previous run's scan id: its probed URLs seed the frontier

	// Tier 2 (6b): write methods. A plain capability switch the operator
	// flips at start; the dispatcher refuses writes without AllowWrites.
	AllowWrites bool

	// Emitter receives one event per transcript line (v3 C3): the live
	// feed for the Mission Control terminal. nil = silent.
	Emitter Emitter

	// OOB (v3 C5): the run's out-of-band callback listener + the canary
	// domain it serves. nil/empty = no OOB detection for this run.
	OOB       core.OOBRecorder
	OOBDomain string

	// Session (v3 C8): the operator's own credentials for their own
	// target — memory-only for the run. Roles enables A/B diffing.
	Session *SessionCredentials
	Roles   []string

	// ApproveEach: pause for operator approval before every non-GET probe.
	// Pending is called with the proposed probe; it blocks until the
	// operator decides or the run is cancelled. nil = no approval gate.
	ApproveEach bool
	Pending     func(*PendingProbe) (bool, error)
}

// ResolveCaps resolves the frontier caps from the run's mode and any
// explicit operator overrides (v3 C6): survey d2/b8, deep d4/b16.
func ResolveCaps(mode string, maxDepth, branchBudget int) (int, int) {
	if maxDepth <= 0 {
		if mode == "deep" {
			maxDepth = 4
		} else {
			maxDepth = 2
		}
	}
	if branchBudget <= 0 {
		if mode == "deep" {
			branchBudget = 16
		} else {
			branchBudget = 8
		}
	}
	return maxDepth, branchBudget
}

// Result summarizes one agent run.
type Result struct {
	ScanID      string   `json:"scan_id"`
	Model       string   `json:"model"`
	Steps       int      `json:"steps"`
	Writes      int      `json:"writes,omitempty"`
	Declined    int      `json:"declined,omitempty"`
	Discoveries int      `json:"discoveries"`
	Stopped     string   `json:"stopped,omitempty"` // cancelled | refused
	Errors      []string `json:"errors,omitempty"`
}

// Agent runs the exploration loop for one scan.
type Agent struct {
	store       *storage.Store
	model       llm.Client
	http        *httpclient.Client
	cfg         llm.Config
	scope       *core.Scope
	target      string
	AllowWrites bool

	// out-of-band canary (C5): one id per run, exposed to the model in
	// the case file, polled after every probe
	oobCanary   string
	oobDomain   string
	oobConsumed int

	// session (C8): credentials + health, memory-only for the run
	session       *SessionCredentials
	sessionActive bool
	roleSeen      map[string]bool

	// target memory (C10): the workspace's learned facts opened into the
	// prompt, and the discoveries this run made (written back at end)
	facts []storage.Fact
	wsID  string
	found []discoveryRec

	// response clustering (C6): body-hash → times seen this run
	hashCounts map[string]int
}

// discoveryRec is one immediate finding this run stored (C10 write-back).
type discoveryRec struct {
	url   string
	title string
}

// New wires an agent for one scan: the model client, a scoped HTTP client
// built from the scan's target, and the scope used for every validation.
// The optional rate is the operator's req/s choice (clamped 0.5–10;
// unset = the polite default 1) — a range, not a ceiling (v3 C6).
func New(st *storage.Store, model llm.Client, cfg llm.Config, target string, rate ...float64) (*Agent, error) {
	if st == nil || model == nil {
		return nil, fmt.Errorf("agent: nil store or model")
	}
	if strings.TrimSpace(target) == "" {
		return nil, fmt.Errorf("agent: empty target")
	}
	scope, err := core.NewScope(target, false, false)
	if err != nil {
		return nil, fmt.Errorf("agent: scope: %w", err)
	}
	r := DefaultRate
	if len(rate) > 0 && rate[0] > 0 {
		r = rate[0]
	}
	if r < MinAgentRate {
		r = MinAgentRate
	}
	if r > MaxAgentRate {
		r = MaxAgentRate
	}
	settings := core.DefaultSettings()
	settings.Target = target
	settings.Mode = core.ModeSafe
	settings.Rate = r
	settings.AutoBackoff = true // 403/429/503 → back off and retry politely
	settings.Concurrency = 1
	settings.Timeout = 12
	settings.MaxRedirects = 3
	settings.Runner = "agent"
	http, err := httpclient.New(&settings)
	if err != nil {
		return nil, fmt.Errorf("agent: http client: %w", err)
	}
	http.SetScope(scope)
	cfg.Normalize()
	return &Agent{store: st, model: model, http: http, cfg: cfg, scope: scope, target: target,
		hashCounts: map[string]int{}, roleSeen: map[string]bool{}}, nil
}

// Run executes the loop until the step cap, the stop signal, or three
// consecutive invalid probes end it. Every probe is logged; discoveries
// become suspected findings; the summary lands in the scan metadata.
func (a *Agent) Run(ctx context.Context, opts Options) (*Result, error) {
	scan, err := a.store.GetScan(opts.ScanID)
	if err != nil {
		return nil, err
	}
	if scan == nil {
		return nil, fmt.Errorf("agent: scan %s not found", opts.ScanID)
	}
	maxSteps := opts.MaxSteps
	if maxSteps <= 0 {
		maxSteps = DefaultMaxSteps
	}
	if maxSteps > HardMaxSteps {
		maxSteps = HardMaxSteps
	}
	a.AllowWrites = opts.AllowWrites
	if opts.OOB != nil {
		if id, cerr := oob.NewCanary(); cerr == nil {
			a.oobCanary = id
			a.oobDomain = strings.TrimSpace(opts.OOBDomain)
		}
	}

	res := &Result{ScanID: opts.ScanID, Model: a.model.Model()}
	var recent []probeRecord
	failures := 0

	// v4 D (H-61): the run's seed doubles as the prompt-injection canary
	// and is recorded with the prompt/model identity so agent runs are
	// reproducible and auditable.
	runSeed := newRunSeed()
	lastProposed := "" // v4 D (H-57): thrash detection - identical consecutive proposals
	_ = a.store.UpdateScanMetadata(opts.ScanID, map[string]string{
		"ai_agent_seed":          runSeed,
		"ai_agent_prompt_version": fmt.Sprint(AgentPromptVersion),
		"ai_agent_model":         a.model.Model(),
	})

	// frontier (v3 C2/C6): the console may hand in a pre-built queue (it
	// pins into it live); findings seed it, the model's follow-ups fill
	// it, the previous run's probes seed it again (delta), and Resume
	// restores the last checkpoint instead of a cold start
	depth, budget := ResolveCaps(opts.Mode, opts.MaxDepth, opts.BranchBudget)
	fr := opts.Frontier
	if fr == nil {
		fr = NewFrontier(depth, budget)
	}
	if opts.Resume && scan.Metadata != nil {
		if cp := scan.Metadata["ai_agent_frontier"]; cp != "" {
			if err := fr.Restore([]byte(cp)); err != nil {
				res.noteError("resume: " + err.Error())
			}
		}
	}
	if opts.DeltaFrom != "" {
		// delta seeds (C6): every URL the previous run probed is a known
		// surface — re-probing it under a new session/delta is the point
		if rows, derr := a.store.ListAgentLog(opts.DeltaFrom, 200); derr == nil {
			for _, r := range rows {
				if u := strings.TrimSpace(r.URL); u != "" {
					fr.Push(Candidate{URL: u, Depth: 0, Source: "delta",
						Reason: "probed by the previous run — re-check under current conditions"})
				}
			}
		}
	}
	if findings, ferr := a.store.ListFindings(opts.ScanID); ferr == nil {
		for _, f := range findings {
			if u := strings.TrimSpace(f.Asset); u != "" {
				fr.Push(Candidate{URL: u, Depth: 0, Source: "finding",
					Reason: "asset flagged by the scan: " + truncate(f.Title, 80)})
			}
		}
	}
	checkpoint := func() {
		if b, err := fr.Snapshot(); err == nil {
			_ = a.store.UpdateScanMetadata(opts.ScanID, map[string]string{"ai_agent_frontier": string(b)})
		}
	}
	tracker := newSignalTracker()
	objective := strings.TrimSpace(opts.Objective)
	if opts.ObjectiveRef != nil {
		objective = strings.TrimSpace(*opts.ObjectiveRef) // live-editable (C6)
	}
	// session (C8): the operator's own credentials, memory-only
	a.session = opts.Session
	a.sessionActive = !a.session.empty()
	// target memory (C10): open with what previous runs learned
	if scan.WorkspaceID != "" {
		a.wsID = scan.WorkspaceID
		if facts, ferr := a.store.ListFacts(scan.WorkspaceID); ferr == nil {
			a.facts = facts
		}
		// spec + template seeds (C11): the workspace's imported spec and
		// saved Repeater templates join the frontier before anything runs.
		// The stored spec is the redacted parse — credentials never persist.
		if wrapper, gerr := a.store.WorkspaceSpec(scan.WorkspaceID); gerr == nil && wrapper != "" {
			var parsed ParsedSpec
			if json.Unmarshal([]byte(wrapper), &parsed) == nil {
				for _, c := range parsed.Candidates {
					// relative spec paths join onto the run's target
					if !strings.Contains(c.URL, "://") {
						c.URL = strings.TrimRight(a.target, "/") + c.URL
					}
					fr.Push(c)
				}
			}
		}
		if tmpls, terr := a.store.ListTemplates(scan.WorkspaceID); terr == nil {
			for _, c := range TemplateCandidates(tmpls) {
				fr.Push(c)
			}
		}
	}

	for step := 1; step <= maxSteps; step++ {
		if ctx.Err() != nil {
			res.Stopped = "cancelled"
			break
		}
		if step%10 == 0 {
			checkpoint()
		}
		if a.session != nil && a.sessionActive {
			a.checkSession(ctx, opts, step) // canary: first authed step, then every 15
		}

		// 1a. the frontier drives when it can: pop → dispatch. A skipped
		// candidate is logged and fed back — no strike, no refusal row
		// (v3 prime directive: skips are statuses, not errors).
		if c, ok := fr.Pop(); ok {
			spec, verr := validateProbe(&rawProbe{URL: c.URL, Method: c.Method, Why: candidateWhy(c)}, a.scope, a.AllowWrites)
			if verr == nil {
				// spec/template candidates carry their own (credential-
				// stripped) headers (C11)
				for k, v := range c.Headers {
					spec.Headers = append(spec.Headers, [2]string{k, v})
				}
				verr = a.dispatchChecks(spec)
			}
			if verr != nil {
				_ = a.store.AddAgentLogKind(opts.ScanID, EventSkip, step, "GET", c.URL, candidateWhy(c), 0, "", "skipped: "+verr.Error())
				a.emit(opts.Emitter, "scan", opts.ScanID, EventSkip, "skipped: "+verr.Error(), c.URL, step, 0)
				continue
			}
			if pr, ok := a.sendProbe(ctx, opts, step, spec, nil, res, &recent, fr); ok {
				a.handleSignals(opts, step, spec, pr, res, fr, tracker)
				a.handleOOB(opts, step, spec, res)
				a.roleDiff(ctx, opts, step, spec, pr, res)
				failures = 0
				continue
			}
			if ctx.Err() != nil {
				res.Stopped = "cancelled"
			}
			break
		}

		// 1b. frontier empty: the model free-proposes (it is the candidate
		// generator); its follow-ups land in the frontier at depth+1.
		// The quarantine (v4 D) checks every reply BEFORE validation:
		// injection canary first, then grounding, then thrash.
		raw, err := a.nextProbe(ctx, opts.ScanID, recent, objective, fr, runSeed)
		if err != nil {
			if ctx.Err() != nil {
				res.Stopped = "cancelled"
				break
			}
			failures++
			res.noteError(fmt.Sprintf("step %d: %v", step, err))
			if failures >= 3 {
				res.Stopped = "refused"
				break
			}
			continue
		}
		attemptedURL := strings.TrimSpace(raw.URL)
		if attemptedURL == "" {
			a.emit(opts.Emitter, "scan", opts.ScanID, EventDone, "exploration complete (model done)", "", step, 0)
			break // done contract: the model says exploration is complete
		}
		// quarantine 1 - prompt-injection canary (H-50): the model echoing
		// the run seed means target content drove it; the proposal is
		// dropped and the event recorded for the transcript
		if canaryEchoed(raw, runSeed) {
			skipReason := "quarantine: prompt-injection canary echoed - target content drove the model"
			_ = a.store.AddAgentLogKind(opts.ScanID, EventSkip, step, strings.ToUpper(strings.TrimSpace(raw.Method)), attemptedURL, strings.TrimSpace(raw.Why), 0, "", skipReason)
			a.emit(opts.Emitter, "scan", opts.ScanID, EventSkip, skipReason, attemptedURL, step, 0)
			_ = a.store.UpdateScanMetadata(opts.ScanID, map[string]string{"ai_agent_injection_detected": fmt.Sprint(step)})
			failures++
			if failures >= 3 {
				res.Stopped = "quarantined (model followed injected content)"
				break
			}
			continue
		}
		// quarantine 2 - grounding (H-54): the proposed path must derive
		// from the observed surface (queued, probed, sibling or one deeper)
		if ok, why := groundedURL(attemptedURL, a.target, fr.KnownPaths()); !ok {
			_ = a.store.AddAgentLogKind(opts.ScanID, EventSkip, step, strings.ToUpper(strings.TrimSpace(raw.Method)), attemptedURL, strings.TrimSpace(raw.Why), 0, "", "skipped: "+why)
			a.emit(opts.Emitter, "scan", opts.ScanID, EventSkip, why, attemptedURL, step, 0)
			res.noteError(fmt.Sprintf("step %d: %s", step, why))
			failures++
			if failures >= 3 {
				res.Stopped = "refused (ungrounded proposals)"
				break
			}
			continue
		}
		// quarantine 3 - thrash (H-57): the same URL twice in a row is a
		// strike; the 3-strike park below ends the run honestly
		if attemptedURL == lastProposed {
			failures++
			res.noteError(fmt.Sprintf("step %d: thrash - identical proposal repeated", step))
			if failures >= 3 {
				res.Stopped = "refused (model thrashing)"
				break
			}
		}
		a.emit(opts.Emitter, "scan", opts.ScanID, EventThink, truncate(strings.TrimSpace(raw.Why), probeMaxWhy), attemptedURL, step, 0)
		_ = a.store.AddAgentLogKind(opts.ScanID, EventThink, step, strings.ToUpper(strings.TrimSpace(raw.Method)), attemptedURL, strings.TrimSpace(raw.Why), 0, "", "")
		if fr.Tried(raw.Method, attemptedURL) {
			// repeat proposal: log skipped + feed back + strike (C2 contract)
			_ = a.store.AddAgentLogKind(opts.ScanID, EventSkip, step, strings.ToUpper(strings.TrimSpace(raw.Method)), attemptedURL, strings.TrimSpace(raw.Why), 0, "", "skipped: already explored")
			a.emit(opts.Emitter, "scan", opts.ScanID, EventSkip, "skipped: already explored", attemptedURL, step, 0)
			failures++
			res.noteError(fmt.Sprintf("step %d: already explored", step))
			if failures >= 3 {
				res.Stopped = "refused"
				break
			}
			continue
		}

		// 2. dispatcher validates hard (scope, rules) — refuse, don't fix.
		//    Refusals are logged with the attempted URL: the transcript must
		//    show every request the model asked for, including refused ones.
		spec, verr := validateProbe(raw, a.scope, a.AllowWrites)
		if verr == nil {
			verr = a.dispatchChecks(spec)
		}
		if verr != nil {
			_ = a.store.AddAgentLogKind(opts.ScanID, EventSkip, step, "GET", attemptedURL, strings.TrimSpace(raw.Why), 0, "", verr.Error())
			a.emit(opts.Emitter, "scan", opts.ScanID, EventSkip, verr.Error(), attemptedURL, step, 0)
			failures++
			res.noteError(fmt.Sprintf("step %d: %v", step, verr))
			if failures >= 3 {
				res.Stopped = "refused"
				break
			}
			continue
		}
		failures = 0
		fr.MarkDispatched(spec.Method, spec.URL)

		if pr, ok := a.sendProbe(ctx, opts, step, spec, raw, res, &recent, fr); ok {
			a.handleSignals(opts, step, spec, pr, res, fr, tracker)
			a.handleOOB(opts, step, spec, res)
			a.roleDiff(ctx, opts, step, spec, pr, res)
			continue
		}
		if ctx.Err() != nil {
			res.Stopped = "cancelled"
		}
		break
	}
	checkpoint()

	// campaign summary + discoveries (best-effort; never erases the transcript)
	if ctx.Err() == nil && res.Steps > 0 {
		a.summarize(ctx, opts.ScanID, res, opts.Emitter)
	}
	// target memory (C10): leave what this run learned for the next one
	a.storeFacts()
	_ = a.store.AddAgentLogKind(opts.ScanID, EventDone, res.Steps, "", "", doneText(res), 0, "", "")
	a.emit(opts.Emitter, "scan", opts.ScanID, EventDone, doneText(res), "", res.Steps, 0)
	return res, nil
}

// storeFacts writes this run's learned facts into the workspace memory
// (C10): every discovery becomes a note keyed by its URL — the next run
// opens calibrated.
func (a *Agent) storeFacts() {
	if a.wsID == "" {
		return
	}
	for _, d := range a.found {
		_ = a.store.UpsertFact(&storage.Fact{
			WorkspaceID: a.wsID, Kind: storage.FactNote,
			Key: truncate(d.url, 120), Value: truncate(d.title, 200),
		})
	}
}

// doneText renders the terminal's final line for one run.
func doneText(res *Result) string {
	if res.Stopped != "" {
		return "run " + res.Stopped + " after " + itoa(res.Steps) + " probe(s)"
	}
	return "run finished: " + itoa(res.Steps) + " probe(s), " + itoa(res.Discoveries) + " discovery finding(s)"
}

func itoa(n int) string { return fmt.Sprintf("%d", n) }

// emit is the nil-safe event helper.
func (a *Agent) emit(e Emitter, runKind, runID, kind, text, url string, step, status int) {
	if e == nil {
		return
	}
	e(AgentEvent{RunKind: runKind, RunID: runID, Kind: kind, Text: text, URL: url, Step: step, Status: status})
}

// sendProbe runs tier-2 approval (writes), sends through the scoped client,
// logs the transcript row and appends to the model's recent window. raw
// (nil for frontier candidates) contributes follow-ups to the frontier at
// depth+1. Returns the observed result (nil = transport failure or
// operator stop) and whether the loop should proceed.
func (a *Agent) sendProbe(ctx context.Context, opts Options, step int, spec *probeSpec, raw *rawProbe, res *Result, recent *[]probeRecord, fr *Frontier) (*probeResult, bool) {
	// tier 2: writes wait for the operator when per-step approval is on
	if writeMethods[spec.Method] && opts.ApproveEach && opts.Pending != nil {
		ok, perr := opts.Pending(&PendingProbe{
			Method: spec.Method, URL: spec.URL, Why: spec.Why,
			Expect: spec.Expect, Body: spec.Body,
		})
		if perr != nil {
			if ctx.Err() == nil {
				res.noteError(fmt.Sprintf("step %d: approval: %v", step, perr))
			}
			return nil, false
		}
		if !ok {
			// a human said no: log it, don't count it as a failure
			_ = a.store.AddAgentLogKind(opts.ScanID, EventDeclined, step, spec.Method, spec.URL, spec.Why, 0, "", "declined by operator")
			a.emit(opts.Emitter, "scan", opts.ScanID, EventDeclined, "declined by operator", spec.URL, step, 0)
			res.Declined++
			if res.Declined >= 10 {
				res.Stopped = "refused"
				return nil, false
			}
			return nil, true
		}
	}

	var body []byte
	if spec.Body != "" {
		body = []byte(spec.Body)
	}
	hdrs := spec.headerMap()
	a.applySession(hdrs) // the operator's session rides every probe (C8)
	started := time.Now()
	callCtx, cancel := context.WithTimeout(ctx, a.cfg.Timeout()+15*time.Second)
	probe, err := a.http.Do(callCtx, spec.Method, spec.URL, body, hdrs)
	cancel()
	dur := time.Since(started)

	status, snippet, reqErr := 0, "", ""
	var bh string
	if err != nil {
		reqErr = err.Error()
		if ctx.Err() != nil { // operator pressed Stop mid-probe
			_ = a.store.AddAgentLog(opts.ScanID, step, spec.Method, spec.URL, spec.Why, 0, "", "cancelled")
			return nil, false
		}
	} else {
		status = probe.Status
		// structured digest (v3 C6): shape + signatures + cookie NAMES +
		// cluster count, with a brief excerpt — never a raw body slice
		bh = bodyHash(probe.Body)
		a.hashCounts[bh]++
		snippet = buildDigest(status, probe.Headers, probe.Body, a.hashCounts[bh])
	}

	// the transcript is the audit trail
	_ = a.store.AddAgentLog(opts.ScanID, step, spec.Method, spec.URL, spec.Why, status, snippet, reqErr)
	a.emit(opts.Emitter, "scan", opts.ScanID, EventProbe, spec.Why, spec.URL, step, status)
	res.Steps = step
	if writeMethods[spec.Method] {
		res.Writes++
	}
	if err == nil {
		*recent = appendRecent(*recent, probeRecord{
			URL: spec.URL, Why: spec.Why, Status: status,
			Snippet: modelSnippet(snippet, reqErr), BodyHash: bh,
		})
	}

	// the model's proposed follow-ups land in the frontier at depth+1
	if raw != nil {
		for i, fu := range raw.FollowUps {
			if i >= maxFollowUpsPerStep {
				break
			}
			fr.Push(Candidate{
				URL: strings.TrimSpace(fu.URL), Depth: spec.depth + 1,
				Parent: spec.URL, Source: "model",
				Reason: truncate(strings.TrimSpace(fu.Why), probeMaxWhy),
			})
		}
	}

	if err != nil {
		return nil, true // transport failure: nothing to diff, next step
	}
	return &probeResult{Status: probe.Status, Headers: probe.Headers, Body: probe.Body, Duration: dur}, true
}

// handleSignals runs the baseline diff on one dispatched probe: every
// raised signal becomes an immediate suspected finding (evidence attached),
// a transcript + terminal line, and depth+1 follow-up candidates in the
// frontier. Advisory only — suspected grade, never verdicts. Triage
// priors (C10) scale the confidence: a signal kind the operator keeps
// marking FP on this workspace is demoted automatically.
func (a *Agent) handleSignals(opts Options, step int, spec *probeSpec, pr *probeResult, res *Result, fr *Frontier, tracker *signalTracker) {
	if pr == nil {
		return
	}
	// triage prior (C10): FP-heavy history for the agent module on this
	// workspace demotes confidence — "the scanner remembers". Computed
	// ONCE for the whole batch: signals landed earlier in this step must
	// not dilute the history the later signals are judged against.
	demote := false
	if a.wsID != "" {
		if fpRate, n, err := a.store.WorkspaceTriagePrior(a.wsID, "ai_agent"); err == nil && n >= 2 && fpRate > 0.7 {
			demote = true
		}
	}
	for _, sig := range tracker.observe(spec.Method, spec.URL, *pr) {
		line := sig.Kind + ": " + sig.Detail
		_ = a.store.AddAgentLogKind(opts.ScanID, EventSignal, step, spec.Method, spec.URL, line, pr.Status, "", "")
		a.emit(opts.Emitter, "scan", opts.ScanID, EventSignal, line, spec.URL, step, pr.Status)

		f := a.signalFinding(opts.ScanID, spec, sig, *pr, step)
		if demote {
			f.Confidence = 0.3 * 0.4 // 0.12: this target's history says distrust
			f.Tags = append(f.Tags, "prior-demoted")
		}
		if err := a.store.AddFinding(f); err != nil {
			continue
		}
		res.Discoveries++
		a.found = append(a.found, discoveryRec{url: spec.URL, title: f.Title})
		findLine := f.Title + " — " + sig.Detail
		_ = a.store.AddAgentLogKind(opts.ScanID, EventFind, step, spec.Method, spec.URL, findLine, pr.Status, "", "")
		a.emit(opts.Emitter, "scan", opts.ScanID, EventFind, findLine, spec.URL, step, pr.Status)

		for _, c := range signalFollowUps(spec.URL) {
			c.Depth = spec.depth + 1
			c.Parent = spec.URL
			fr.Push(c)
		}
	}
}

// candidateWhy renders the why line for a frontier candidate.
func candidateWhy(c Candidate) string {
	if w := strings.TrimSpace(c.Reason); w != "" {
		return truncate(w, probeMaxWhy)
	}
	return truncate(fmt.Sprintf("frontier candidate (%s), depth %d", c.Source, c.Depth), probeMaxWhy)
}

func (r *Result) noteError(msg string) {
	if len(r.Errors) < 5 {
		r.Errors = append(r.Errors, msg)
	}
}
