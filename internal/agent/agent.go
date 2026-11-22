// Package agent is the AI exploration loop (phase 6a): the model proposes
// ONE GET request at a time; a deterministic dispatcher validates it (scope,
// size, header rules, budget) and sends it through ZERQON's scoped, rate-
// limited HTTP client. The model never holds a socket and never sees more
// power than a validated probe.
//
// This package is explicitly networked — that is its whole purpose. The
// advisory analyst (internal/analyst) remains request-free by guard test.
// Agent discoveries are stored as suspected-grade findings for human
// confirmation; they are never verdicts.
package agent

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/httpclient"
	"github.com/IloveSinigang666/zerqon/internal/llm"
	"github.com/IloveSinigang666/zerqon/internal/storage"
)

// Defaults for one agent run. All overridable at start, all capped.
const (
	DefaultMaxSteps   = 25
	HardMaxSteps      = 60
	DefaultSnippetCap = 400
	MaxDiscoveries    = 5
)

// ErrRefused accumulates when the model keeps producing invalid probes; the
// loop stops after three in a row rather than burning budget.
var errConsecutive = errors.New("agent: three consecutive invalid probes")

// Options configures one agent run.
type Options struct {
	ScanID     string
	MaxSteps   int
	Permission bool // must be true: the same authorization a scan requires

	// Tier 2 (6b): write methods. Requires the typed confirmation at the
	// API layer; the dispatcher refuses writes without AllowWrites.
	AllowWrites bool
	// ApproveEach: pause for operator approval before every non-GET probe.
	// Pending is called with the proposed probe; it blocks until the
	// operator decides or the run is cancelled. nil = no approval gate.
	ApproveEach bool
	Pending     func(*PendingProbe) (bool, error)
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
}

// New wires an agent for one scan: the model client, a scoped HTTP client
// built from the scan's target, and the scope used for every validation.
func New(st *storage.Store, model llm.Client, cfg llm.Config, target string) (*Agent, error) {
	if st == nil || model == nil {
		return nil, fmt.Errorf("agent: nil store or model")
	}
	if strings.TrimSpace(target) == "" {
		return nil, fmt.Errorf("agent: empty target")
	}
	scope, err := core.NewScope(target, false)
	if err != nil {
		return nil, fmt.Errorf("agent: scope: %w", err)
	}
	settings := core.DefaultSettings()
	settings.Target = target
	settings.Mode = core.ModeSafe
	settings.Rate = 1 // the agent is deliberately slow and polite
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
	return &Agent{store: st, model: model, http: http, cfg: cfg, scope: scope, target: target}, nil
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
	if !opts.Permission {
		return nil, fmt.Errorf("agent: permission confirmation required")
	}
	maxSteps := opts.MaxSteps
	if maxSteps <= 0 {
		maxSteps = DefaultMaxSteps
	}
	if maxSteps > HardMaxSteps {
		maxSteps = HardMaxSteps
	}
	a.AllowWrites = opts.AllowWrites

	res := &Result{ScanID: opts.ScanID, Model: a.model.Model()}
	var recent []probeRecord
	failures := 0

	for step := 1; step <= maxSteps; step++ {
		if ctx.Err() != nil {
			res.Stopped = "cancelled"
			break
		}

		// 1. the model proposes one probe (raw; validation is the dispatcher's job)
		raw, err := a.nextProbe(ctx, opts.ScanID, recent)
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

		// 2. dispatcher validates hard (scope, rules) — refuse, don't fix.
		//    Refusals are logged with the attempted URL: the transcript must
		//    show every request the model asked for, including refused ones.
		spec, verr := validateProbe(raw, a.scope, a.AllowWrites)
		if verr == nil {
			verr = a.dispatchChecks(spec)
		}
		if verr != nil {
			_ = a.store.AddAgentLog(opts.ScanID, step, "GET", attemptedURL, strings.TrimSpace(raw.Why), 0, "", verr.Error())
			failures++
			res.noteError(fmt.Sprintf("step %d: %v", step, verr))
			if failures >= 3 {
				res.Stopped = "refused"
				break
			}
			continue
		}
		failures = 0

		// 3. tier 2: writes wait for the operator when per-step approval is on
		if writeMethods[spec.Method] && opts.ApproveEach && opts.Pending != nil {
			ok, perr := opts.Pending(&PendingProbe{
				Method: spec.Method, URL: spec.URL, Why: spec.Why,
				Expect: spec.Expect, Body: spec.Body,
			})
			if perr != nil {
				if ctx.Err() != nil {
					res.Stopped = "cancelled"
					break
				}
				res.noteError(fmt.Sprintf("step %d: approval: %v", step, perr))
				continue
			}
			if !ok {
				// a human said no: log it, don't count it as a failure
				_ = a.store.AddAgentLog(opts.ScanID, step, spec.Method, spec.URL, spec.Why, 0, "", "declined by operator")
				res.Declined++
				if res.Declined >= 10 {
					res.Stopped = "refused"
					break
				}
				continue
			}
		}

		// 4. send through the scoped, rate-limited client
		var body []byte
		if spec.Body != "" {
			body = []byte(spec.Body)
		}
		callCtx, cancel := context.WithTimeout(ctx, a.cfg.Timeout()+15*time.Second)
		probe, err := a.http.Do(callCtx, spec.Method, spec.URL, body, spec.headerMap())
		cancel()

		status, snippet, reqErr := 0, "", ""
		if err != nil {
			reqErr = err.Error()
			if ctx.Err() != nil { // operator pressed Stop mid-probe
				_ = a.store.AddAgentLog(opts.ScanID, step, spec.Method, spec.URL, spec.Why, 0, "", "cancelled")
				res.Stopped = "cancelled"
				break
			}
		} else {
			status = probe.Status
			snippet = truncate(probe.Body, DefaultSnippetCap)
		}

		// 5. the transcript is the audit trail
		_ = a.store.AddAgentLog(opts.ScanID, step, spec.Method, spec.URL, spec.Why, status, snippet, reqErr)
		res.Steps = step
		if writeMethods[spec.Method] {
			res.Writes++
		}
		recent = appendRecent(recent, probeRecord{
			URL: spec.URL, Why: spec.Why, Status: status,
			Snippet: modelSnippet(snippet, reqErr),
		})
	}

	// campaign summary + discoveries (best-effort; never erases the transcript)
	if ctx.Err() == nil && res.Steps > 0 {
		a.summarize(ctx, opts.ScanID, res)
	}
	return res, nil
}

func (r *Result) noteError(msg string) {
	if len(r.Errors) < 5 {
		r.Errors = append(r.Errors, msg)
	}
}
