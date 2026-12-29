package web

// lab.go: the console's evaluation-lab screen backend. It runs the SAME
// `internal/lab` harness the CLI drives (real model, real campaigns) and
// streams progress to a big-screen read-only view: which case is running,
// per-run outcomes as they land, and the aggregate metrics so far.
//
// One lab run at a time per process. The run state lives in the server
// (not a store) - it is a live process view, not a record; the CLI's
// --out/--markdown remain the way to persist baselines.

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/lab"
)

// labRunView is one run's trimmed outcome for the screen - the full
// RunResult carries findings/traces/knowledge snapshots the screen does
// not need (they stay in the JSON report the CLI writes).
type labRunView struct {
	CaseID          string            `json:"case_id"`
	CaseName        string            `json:"case_name"`
	Category        string            `json:"category"`
	Rep             int               `json:"rep"`
	Passed          bool              `json:"passed"`
	NotRun          bool              `json:"not_run"`
	Terminal        string            `json:"terminal"`
	RunError        string            `json:"run_error,omitempty"`
	Findings        int               `json:"findings"`
	Recall          float64           `json:"recall"`
	Precision       float64           `json:"precision"`
	NegativeHits    int               `json:"negative_hits"`
	Tokens          int64             `json:"tokens"`
	DurationSec     float64           `json:"duration_seconds"`
	ModelCalls      int               `json:"model_calls"`
	ModelFailures   int               `json:"model_failures"`
	PromptEstMean   float64           `json:"prompt_est_mean"`
	FaultsTriggered int               `json:"faults_triggered"`
	Assertions      []labAssertionHit `json:"assertions,omitempty"`
}

type labAssertionHit struct {
	Type   string `json:"type"`
	Passed bool   `json:"passed"`
	Detail string `json:"detail,omitempty"`
}

// labState is the screen's whole world: polled every couple of seconds.
type labState struct {
	Running   bool   `json:"running"`
	Done      bool   `json:"done"`
	StartedAt string `json:"started_at,omitempty"`
	Corpus    string `json:"corpus,omitempty"`
	Split     string `json:"split,omitempty"`
	Reps      int    `json:"reps,omitempty"`
	Manifest  string `json:"manifest,omitempty"`
	Model     string `json:"model,omitempty"`
	TotalRuns int    `json:"total_runs"`
	DoneRuns  int    `json:"done_runs"`
	Error     string `json:"error,omitempty"`

	Current *labCurrent   `json:"current,omitempty"`
	Metrics *lab.Metrics  `json:"metrics,omitempty"`
	Results []labRunView  `json:"results,omitempty"`
	Traces  []labTraceHit `json:"traces,omitempty"`
}

// labTraceHit is one line of the live model-activity terminal: what the
// planner decided or the worker did, bounded and redacted-free (payloads
// are the campaign's own summaries, never raw secrets).
type labTraceHit struct {
	At    string `json:"at"`
	Case  string `json:"case"`
	Rep   int    `json:"rep"`
	Role  string `json:"role"`
	Kind  string `json:"kind"`
	Tool  string `json:"tool,omitempty"`
	Text  string `json:"text,omitempty"`
	IsErr bool   `json:"is_err,omitempty"`
}

type labCurrent struct {
	CaseID    string `json:"case_id"`
	CaseName  string `json:"case_name"`
	Category  string `json:"category"`
	Rep       int    `json:"rep"`
	StartedAt string `json:"started_at"`
}

// labJob is one lab evaluation in flight (or its finished record until the
// next start).
type labJob struct {
	mu     sync.Mutex
	cancel context.CancelFunc

	running bool
	done    bool
	err     string

	startedAt time.Time
	corpus    string
	split     string
	reps      int
	manifest  string
	model     string
	total     int

	current   *labCurrent
	results   []labRunView
	completed []lab.RunResult // full results for the running aggregate
	metrics   *lab.Metrics
	// traces is the live model-activity ring buffer (newest last) - the
	// terminal the screen renders. Trimmed views only.
	traces []labTraceHit
}

// labTraceLimit bounds the live terminal's ring buffer.
const labTraceLimit = 120

func (j *labJob) snapshot() labState {
	j.mu.Lock()
	defer j.mu.Unlock()
	st := labState{
		Running: j.running, Done: j.done, Error: j.err,
		StartedAt: orEmptyTime(j.startedAt), Corpus: j.corpus, Split: j.split,
		Reps: j.reps, Manifest: j.manifest, Model: j.model, TotalRuns: j.total,
		DoneRuns: len(j.results), Current: j.current, Metrics: j.metrics,
	}
	st.Results = append([]labRunView(nil), j.results...)
	st.Traces = append([]labTraceHit(nil), j.traces...)
	return st
}

// pushTrace appends one trimmed trace line to the ring buffer, tagged with
// the case/rep in flight when it arrived.
func (j *labJob) pushTrace(tr core.Trace) {
	if tr.Role == "" && tr.Kind == "" {
		return
	}
	hit := labTraceHit{
		At:   tr.CreatedAt.UTC().Format("15:04:05"),
		Role: tr.Role, Kind: tr.Kind, Tool: tr.Tool,
		IsErr: tr.Kind == "error" || tr.Kind == "finding_denied",
	}
	if tr.IntentID != "" {
		// Worker lines name the pass; the planner's own lines do not.
		hit.Case = "" // the current case is implied by the running banner
	}
	// Payload text: the campaign's own summaries ("text", "extra",
	// "summary", "error", "objectives", "action") - bounded.
	if len(tr.Payload) > 0 {
		var p map[string]any
		if json.Unmarshal(tr.Payload, &p) == nil {
			hit.Text = labTraceText(p)
		}
	}
	if hit.Text == "" && tr.Tool != "" {
		hit.Text = tr.Tool
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	// Tag with the case in flight when the trace has no better context.
	if j.current != nil && hit.Case == "" {
		hit.Case = j.current.CaseID
		hit.Rep = j.current.Rep
	}
	j.traces = append(j.traces, hit)
	if len(j.traces) > labTraceLimit {
		j.traces = j.traces[len(j.traces)-labTraceLimit:]
	}
}

// labTraceText renders a bounded one-line summary from a trace payload's
// human fields.
func labTraceText(p map[string]any) string {
	pick := func(keys ...string) string {
		for _, k := range keys {
			if v, ok := p[k].(string); ok && strings.TrimSpace(v) != "" {
				return truncateRunes(strings.TrimSpace(v), 160)
			}
		}
		return ""
	}
	if s := pick("text", "summary", "reason", "detail", "error"); s != "" {
		return s
	}
	if objs, ok := p["objectives"].([]any); ok && len(objs) > 0 {
		parts := make([]string, 0, len(objs))
		for _, o := range objs {
			if s, ok := o.(string); ok {
				parts = append(parts, s)
			}
		}
		return truncateRunes(strings.Join(parts, "; "), 160)
	}
	if a, ok := p["action"].(string); ok && a != "" {
		if d, ok := p["detail"].(string); ok && d != "" {
			return truncateRunes(a+" - "+d, 160)
		}
		return a
	}
	return ""
}

// truncateRunes bounds s to n runes with an ellipsis.
func truncateRunes(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	if n <= 1 {
		return ""
	}
	return string(r[:n-1]) + "…"
}

func orEmptyTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

// labStart launches one lab evaluation. Body: {corpus?, reps?}.
func (s *Server) labStart(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Corpus string `json:"corpus"`
		Reps   int    `json:"reps"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	corpus := body.Corpus
	if corpus == "" {
		corpus = "lab/cases/dev"
	}
	reps := body.Reps
	if reps <= 0 {
		reps = 1
	}
	if reps > 10 {
		reps = 10
	}
	dir, err := resolveLabCorpus(corpus)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	cases, err := lab.LoadCorpus(dir)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "lab: corpus: "+err.Error())
		return
	}
	manifest, err := lab.ManifestFor(dir)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "lab: manifest: "+err.Error())
		return
	}
	model, _, merr := s.v2EngineModel()
	if merr != nil {
		msg := merr.Error()
		var ae *analysisError
		if errors.As(merr, &ae) {
			msg = ae.Error()
		}
		writeErr(w, http.StatusConflict, msg)
		return
	}
	if err := model.Health(r.Context()); err != nil {
		writeErr(w, http.StatusConflict, "lab: llm health: "+err.Error())
		return
	}

	s.labMu.Lock()
	if s.labJob == nil {
		s.labJob = &labJob{}
	}
	j := s.labJob
	if j.running {
		s.labMu.Unlock()
		writeErr(w, http.StatusConflict, "a lab run is already in progress")
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	*j = labJob{
		running: true, cancel: cancel,
		startedAt: time.Now().UTC(),
		corpus:    corpus, split: "dev", reps: reps,
		manifest: manifest.Hash, model: model.Model(),
		total: len(cases) * reps,
	}
	s.labMu.Unlock()

	opts := lab.RunOptions{
		Repetitions: reps,
		Timeout:     15 * time.Minute,
		Model:       model,
		OnRunStart: func(c lab.Case, rep int) {
			j.mu.Lock()
			j.current = &labCurrent{
				CaseID: c.ID, CaseName: c.Name, Category: string(c.Category),
				Rep: rep, StartedAt: time.Now().UTC().Format(time.RFC3339),
			}
			j.mu.Unlock()
		},
		OnRunDone: func(c lab.Case, rep int, res lab.RunResult) {
			j.mu.Lock()
			j.results = append(j.results, labRunViewOf(res))
			j.completed = append(j.completed, res)
			j.metrics = lab.AggregateMetrics(j.completed)
			j.current = nil
			j.mu.Unlock()
		},
		OnTrace: func(c lab.Case, rep int, tr core.Trace) {
			j.pushTrace(tr)
		},
	}
	go func() {
		// The run outlives the HTTP request that started it; only Stop
		// (or process exit) cancels it.
		results, rerr := lab.RunCorpus(ctx, cases, opts)
		j.mu.Lock()
		j.running = false
		j.done = true
		if rerr != nil {
			j.err = rerr.Error()
		} else if ctx.Err() != nil {
			j.err = "stopped by the operator"
		} else {
			j.metrics = lab.AggregateMetrics(results)
		}
		j.current = nil
		j.mu.Unlock()
	}()
	writeJSON(w, http.StatusAccepted, j.snapshot())
}

// labStop cancels the in-flight run; the current campaign finishes its
// unwind (context cancellation), queued cases do not start.
func (s *Server) labStop(w http.ResponseWriter, r *http.Request) {
	s.labMu.Lock()
	j := s.labJob
	var running bool
	if j != nil {
		j.mu.Lock()
		running = j.running
		if running && j.cancel != nil {
			j.cancel()
		}
		j.mu.Unlock()
	}
	s.labMu.Unlock()
	if j == nil || !running {
		writeErr(w, http.StatusConflict, "no lab run in progress")
		return
	}
	writeJSON(w, http.StatusAccepted, j.snapshot())
}

func (s *Server) labState(w http.ResponseWriter, r *http.Request) {
	s.labMu.Lock()
	j := s.labJob
	s.labMu.Unlock()
	if j == nil {
		writeJSON(w, http.StatusOK, labState{})
		return
	}
	writeJSON(w, http.StatusOK, j.snapshot())
}

// resolveLabCorpus finds the corpus directory: as given, then relative to
// the working directory, then relative to the executable (the console may
// run from dist/ with the repo one level up).
func resolveLabCorpus(corpus string) (string, error) {
	if lab.CorpusExists(corpus) {
		return corpus, nil
	}
	if filepath.IsAbs(corpus) {
		return "", errors.New("lab: corpus directory not found: " + corpus)
	}
	for _, base := range []string{".", "..", "../.."} {
		cand := filepath.Join(base, corpus)
		if lab.CorpusExists(cand) {
			return cand, nil
		}
	}
	return "", errors.New("lab: corpus directory not found: " + corpus + " (the console resolves it against the working directory and the executable's repo root)")
}

func labRunViewOf(res lab.RunResult) labRunView {
	v := labRunView{
		CaseID: res.CaseID, CaseName: res.CaseName, Category: string(res.Category),
		Rep: res.Repetition, Passed: res.GoalCompleted, NotRun: res.NotRun,
		Terminal: res.Terminal, RunError: res.RunError,
		Findings: res.Findings, Recall: res.Recall, Precision: res.Precision,
		NegativeHits: res.NegativeHits, Tokens: res.Tokens,
		DurationSec: res.DurationSec, ModelCalls: res.ModelCalls,
		ModelFailures: res.ModelFailures, FaultsTriggered: res.FaultsTriggered,
	}
	if res.PromptEst.Decisions > 0 {
		v.PromptEstMean = res.PromptEst.Mean
	}
	for _, a := range res.Assertions {
		v.Assertions = append(v.Assertions, labAssertionHit{Type: a.Type, Passed: a.Passed, Detail: a.Detail})
	}
	return v
}
