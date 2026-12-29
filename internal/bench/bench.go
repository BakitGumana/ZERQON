package bench

// Measurement rig (v4 C2, register H-01/H-13/H-14): ground truth in, per
// class precision/recall out. `zerqon bench` runs the FULL pipeline
// (registry + verification, exactly as a real scan) against a live target
// and scores the findings against a labeled corpus.
//
// The corpus is a directory of JSON case files. A case names a target and
// its planted findings ("this class on this path MUST be reported") and
// optional negatives ("this path must stay silent"). The gate every new
// module passes: measured precision/recall, or it doesn't merge.

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/detection"
	"github.com/IloveSinigang666/zerqon/internal/engine"
	"github.com/IloveSinigang666/zerqon/internal/httpclient"
)

// Planted is one labeled expectation in a case file.
type Planted struct {
	// Class is the finding Kind prefix to match ("sqli" matches
	// "sqli-error:q"); empty matches any class at the path.
	Class string `json:"class"`
	// Path is a substring the finding's asset/URL must contain.
	Path string `json:"path"`
	// Param optionally narrows the match to a parameter name in the Kind.
	Param string `json:"param,omitempty"`
	// Verdict is the minimum expected verdict: vulnerable | suspected.
	Verdict string `json:"verdict,omitempty"`
	// Negative marks must-NOT-fire expectations (FP probes).
	Negative bool `json:"negative,omitempty"`
	// Note is a human comment (what this label proves).
	Note string `json:"note,omitempty"`
}

// Case is one corpus case file.
type Case struct {
	Name    string    `json:"name"`
	Target  string    `json:"target"`
	Mode    string    `json:"mode"`
	Planted []Planted `json:"planted"`
}

// ClassScore is the measured outcome for one class.
type ClassScore struct {
	Class    string    `json:"class"`
	Positive int       `json:"positive"` // labeled expectations
	Recalled int       `json:"recalled"` // expectations the scan met
	Missed   []Planted `json:"missed"`   // FN work order: what the scan failed to find
}

// NegativeScore is the measured outcome for one negative label.
type NegativeScore struct {
	Path    string `json:"path"`
	Hit     bool   `json:"hit"` // a finding fired at this path (hard FP)
	Module  string `json:"module,omitempty"`
	Finding string `json:"finding,omitempty"`
}

// Report is the bench outcome for one case.
type Report struct {
	Case        string              `json:"case"`
	Target      string              `json:"target"`
	Mode        string              `json:"mode"`
	DurationSec float64             `json:"duration_seconds"`
	Requests    int64               `json:"requests"`
	Classes     []ClassScore        `json:"classes"`
	Negatives   []NegativeScore     `json:"negatives"`
	Recall      float64             `json:"recall"`    // recalled / positives
	Precision   float64             `json:"precision"` // matched findings / total findings
	Findings    int                 `json:"findings"`  // total findings reported
	FN          []Planted           `json:"fn_work_order"`
	Kills       map[string]int64    `json:"kill_counters"` // stage waterfall (H-16)
	FPFindings  []map[string]string `json:"fp_findings"`   // findings matching no positive label
}

// LoadCases reads every *.json file in the corpus dir.
func LoadCases(dir string) ([]Case, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("bench: corpus dir: %w", err)
	}
	var cases []Case
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, fmt.Errorf("bench: read %s: %w", e.Name(), err)
		}
		var c Case
		if err := json.Unmarshal(b, &c); err != nil {
			return nil, fmt.Errorf("bench: parse %s: %w", e.Name(), err)
		}
		if c.Target == "" || len(c.Planted) == 0 {
			return nil, fmt.Errorf("bench: %s needs target and planted labels", e.Name())
		}
		cases = append(cases, c)
	}
	sort.Slice(cases, func(i, j int) bool { return cases[i].Name < cases[j].Name })
	return cases, nil
}

// RunCase executes one case against its live target: full registry (network
// modules excluded - they have their own tests), full verification, recall
// mode honored. The Engine construction mirrors the e2e coverage test so
// bench numbers describe the real pipeline, not a special one.
func RunCase(ctx context.Context, c Case, recallMode bool, timeout time.Duration) (*Report, error) {
	settings := core.DefaultSettings()
	settings.Target = c.Target
	settings.Mode = core.Mode(c.Mode)
	if settings.Mode == "" {
		settings.Mode = core.ModeAggressive
	}
	settings.RecallMode = recallMode

	exclude := map[string]bool{
		"subdomains": true, "ct": true, "wayback": true, "dns": true,
		"email_security": true, "cloud": true, "takeover": true, "tls": true,
		"ports": true, "http_oob": true, "dns_oob": true,
	}
	var registry []core.Module
	for _, m := range engine.DefaultRegistry() {
		if !exclude[m.Name()] {
			registry = append(registry, m)
		}
	}

	client, err := httpclient.New(&settings)
	if err != nil {
		return nil, err
	}

	var mu sync.Mutex
	var findings []core.Finding
	sink := &detection.Sink{
		Bus:          &core.EventBus{},
		VerifyRounds: 1,
		RecallMode:   recallMode,
		OnFinding: func(f *core.Finding) {
			mu.Lock()
			findings = append(findings, *f)
			mu.Unlock()
		},
	}
	eng := &core.Engine{
		Registry: registry,
		Bus:      sink.Bus,
		Client:   client,
		Finder:   sink,
	}
	eng.ScanID = "bench"

	start := time.Now()
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if _, err := eng.Run(runCtx, &settings); err != nil {
		return nil, fmt.Errorf("bench: scan run: %w", err)
	}

	rep := &Report{
		Case:        c.Name,
		Target:      c.Target,
		Mode:        string(settings.Mode),
		DurationSec: time.Since(start).Seconds(),
		Requests:    eng.TotalRequests(),
		Findings:    len(findings),
		Kills:       sink.KillCounters(),
	}

	mu.Lock()
	defer mu.Unlock()
	sc := ScoreFindings(c, findings)
	rep.Classes = sc.Classes
	rep.FN = sc.FN
	rep.FPFindings = sc.FPFindings
	rep.Negatives = sc.Negatives
	rep.Recall = sc.Recall
	rep.Precision = sc.Precision
	return rep, nil
}

// BenchOutput is what WriteReport persists: per-case reports plus the
// aggregate with its Wilson bounds.
type BenchOutput struct {
	GeneratedAt string    `json:"generated_at"`
	Aggregate   Aggregate `json:"aggregate"`
	Reports     []Report  `json:"reports"`
}

// WriteReport persists the JSON report.
func WriteReport(path string, reports []Report, agg Aggregate) error {
	out := BenchOutput{
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		Aggregate:   agg,
		Reports:     reports,
	}
	b, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o644)
}
