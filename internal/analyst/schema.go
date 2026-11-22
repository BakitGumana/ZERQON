package analyst

// Response validation, fail closed. Anything the model sends that does not
// match the contract is an error: no row is stored, one failure is counted.

import (
	"fmt"
	"strings"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/core"
)

// Field limits for model output (chars).
const (
	maxWhy        = 400
	maxReportNote = 300
	maxNextChecks = 5
	maxCheckLen   = 120
)

// rawAnalysis mirrors exactly what the model is asked to return.
type rawAnalysis struct {
	Assessment   string   `json:"assessment"`
	Priority     int      `json:"priority"`
	Confidence   float64  `json:"confidence"`
	Why          string   `json:"why"`
	NextChecks   []string `json:"next_checks"`
	ReportNote   string   `json:"report_note"`
	EvidenceRefs []string `json:"evidence_refs"`
}

// normalize validates and clamps a model reply into a FindingAnalysis.
func normalize(raw *rawAnalysis, f core.Finding, model, pass string, allowedKinds map[string]bool) (*core.FindingAnalysis, error) {
	assessment := strings.ToLower(strings.TrimSpace(raw.Assessment))
	if !core.ValidAssessment(assessment) {
		return nil, fmt.Errorf("assessment %q not in likely_real|likely_fp|needs_manual", raw.Assessment)
	}
	why := strings.TrimSpace(raw.Why)
	if why == "" {
		return nil, fmt.Errorf("why is required")
	}

	priority := raw.Priority
	if priority < 1 {
		priority = 1
	}
	if priority > 5 {
		priority = 5
	}
	confidence := raw.Confidence
	if confidence < 0 {
		confidence = 0
	}
	if confidence > 1 {
		confidence = 1
	}

	var checks []string
	for _, c := range raw.NextChecks {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		checks = append(checks, truncate(c, maxCheckLen))
		if len(checks) >= maxNextChecks {
			break
		}
	}

	var refs []string
	seen := map[string]bool{}
	for _, r := range raw.EvidenceRefs {
		r = strings.ToLower(strings.TrimSpace(r))
		if r == "" || seen[r] || !allowedKinds[r] {
			continue // cite only kinds that were actually sent
		}
		seen[r] = true
		refs = append(refs, r)
	}

	return &core.FindingAnalysis{
		FindingID:    f.ID,
		Model:        model,
		PromptVer:    core.AnalysisPromptVersion,
		Pass:         pass,
		Assessment:   core.Assessment(assessment),
		Priority:     priority,
		Confidence:   confidence,
		Why:          truncate(why, maxWhy),
		NextChecks:   checks,
		ReportNote:   truncate(strings.TrimSpace(raw.ReportNote), maxReportNote),
		EvidenceRefs: refs,
		AnalyzedAt:   time.Now(),
	}, nil
}
