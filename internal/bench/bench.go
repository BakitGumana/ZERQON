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
	// score positives per class, collect FN work order
	byClass := map[string]*ClassScore{}
	for _, p := range c.Planted {
		if p.Negative {
			continue
		}
		cls := p.Class
		if cls == "" {
			cls = "(any)"
		}
		sc := byClass[cls]
		if sc == nil {
			sc = &ClassScore{Class: cls}
			byClass[cls] = sc
		}
		sc.Positive++
		if matchPlanted(findings, p) {
			sc.Recalled++
		} else {
			sc.Missed = append(sc.Missed, p)
			rep.FN = append(rep.FN, p)
		}
	}
	var positives int
	var recalled int
	for _, sc := range byClass {
		positives += sc.Positive
		recalled += sc.Recalled
		rep.Classes = append(rep.Classes, *sc)
	}
	sort.Slice(rep.Classes, func(i, j int) bool { return rep.Classes[i].Class < rep.Classes[j].Class })
	if positives > 0 {
		rep.Recall = float64(recalled) / float64(positives)
	}
	// precision: findings that match no positive label (negatives are
	// checked separately - a hit on a negative is a hard FP)
	for _, f := range findings {
		if !matchesAnyPositive(findings, c.Planted, f) {
			rep.FPFindings = append(rep.FPFindings, map[string]string{
				"module": f.Module, "kind": kindOf(f), "asset": f.Asset,
				"title": f.Title, "verdict": string(f.Verdict),
			})
		}
	}
	if len(findings) > 0 {
		rep.Precision = float64(len(findings)-len(rep.FPFindings)) / float64(len(findings))
	}
	// Negatives: a hit is a finding whose probe URL lands on the negative
	// path - the hard FP signal (a verifier that "kept silent" scores 0).
	for _, p := range c.Planted {
		if !p.Negative || p.Path == "" {
			continue
		}
		ns := NegativeScore{Path: p.Path}
		for _, f := range findings {
			if strings.Contains(f.Asset, p.Path) || strings.Contains(probeURLOf(f), p.Path) {
				ns.Hit = true
				ns.Module = f.Module
				ns.Finding = f.Title
				break
			}
		}
		rep.Negatives = append(rep.Negatives, ns)
	}
	return rep, nil
}

// matchPlanted reports whether ANY finding satisfies the label.
func matchPlanted(findings []core.Finding, p Planted) bool {
	for _, f := range findings {
		if plantedMatches(f, p) {
			return true
		}
	}
	return false
}

func matchesAnyPositive(findings []core.Finding, planted []Planted, f core.Finding) bool {
	for _, p := range planted {
		if !p.Negative && plantedMatches(f, p) {
			return true
		}
	}
	return false
}

func plantedMatches(f core.Finding, p Planted) bool {
	kind := kindOf(f)
	if p.Class != "" && !strings.HasPrefix(kind, p.Class) {
		return false
	}
	if p.Path != "" && !strings.Contains(f.Asset, p.Path) && !strings.Contains(probeURLOf(f), p.Path) {
		return false
	}
	if p.Param != "" && !strings.Contains(kind, p.Param) {
		return false
	}
	if p.Verdict != "" {
		switch p.Verdict {
		case "vulnerable":
			if f.Verdict != core.VerdictVulnerable {
				return false
			}
		case "suspected":
			if f.Verdict != core.VerdictVulnerable && f.Verdict != core.VerdictSuspected {
				return false
			}
		}
	}
	return true
}

// kindOf extracts the candidate Kind from the finding's request-evidence
// metadata (the pipeline stores kind there; the findings table keeps
// module+title+fingerprint).
func kindOf(f core.Finding) string {
	for _, ev := range f.Evidence {
		if ev.Kind != "request" || ev.Metadata == nil {
			continue
		}
		if k := ev.Metadata["kind"]; k != "" {
			return k
		}
	}
	return ""
}

// probeURLOf extracts the probe URL from the finding's note evidence.
func probeURLOf(f core.Finding) string {
	for _, ev := range f.Evidence {
		if ev.Kind == "note" && strings.HasPrefix(ev.Content, "probe URL: ") {
			return strings.TrimPrefix(ev.Content, "probe URL: ")
		}
	}
	return f.Asset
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
