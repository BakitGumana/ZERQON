package core

import "time"

// Assessment is the local model's advisory opinion about one finding. It is
// NOT a verdict: the detection engine's verdict, severity and confidence are
// never changed by analysis.
type Assessment string

const (
	AssessmentLikelyReal Assessment = "likely_real"
	AssessmentLikelyFP   Assessment = "likely_fp"
	AssessmentNeedsHuman Assessment = "needs_manual"
)

// ValidAssessment reports whether s is a known assessment value.
func ValidAssessment(s string) bool {
	switch Assessment(s) {
	case AssessmentLikelyReal, AssessmentLikelyFP, AssessmentNeedsHuman:
		return true
	}
	return false
}

// Analysis passes recorded on FindingAnalysis. "default" is the standard
// 4B pass; "deep" is the deliberate 9B review.
const (
	PassDefault = "default"
	PassDeep    = "deep"
)

// PromptVersion pins the analyst prompt contract. Bump when the prompt or
// schema changes so stored rows stay interpretable.
const AnalysisPromptVersion = 1

// ScrapePromptVersion pins the scraper-annotation prompt contract.
const ScrapePromptVersion = 1

// PlanPromptVersion pins the next-step-planner prompt contract.
const PlanPromptVersion = 1

// NarrativePromptVersion pins the AI-report-narrative prompt contract.
const NarrativePromptVersion = 1

// AINarrative is the advisory report narrative: one model pass over a
// scan's verified findings (autonomous engine, chat drafts and v1 modules
// all land in the same table) that writes the connective prose the report
// renders around them. It is a SECOND OPINION, like every analysis pass:
// it never changes a verdict, a severity or a confidence, and renderers
// must label it as AI-generated.
type AINarrative struct {
	ScanID             string           `json:"scan_id"`
	ExecutiveSummary   string           `json:"executive_summary"`
	KeyObservations    []NarrativePoint `json:"key_observations,omitempty"`
	RecommendedActions []string         `json:"recommended_actions,omitempty"`
	RiskStory          string           `json:"risk_story,omitempty"`
	Model              string           `json:"model,omitempty"`
	PromptVersion      int              `json:"prompt_version"`
	CreatedAt          time.Time        `json:"created_at"`
}

// NarrativePoint is one observation: a title plus its supporting detail.
type NarrativePoint struct {
	Title  string `json:"title"`
	Detail string `json:"detail,omitempty"`
}

// PayloadPromptVersion pins the payload-draft prompt contract. v2: the case
// file marks the recorded request as already executed, drafts must state how
// they differ (variation), and verbatim repeats must be justified.
const PayloadPromptVersion = 2

// PayloadDraft is one LLM-drafted request for the operator to review in the
// Repeater. It is a SUGGESTION: nothing ever sends it automatically, and a
// draft's results are Repeater history - never findings or verdicts. The
// URL must stay on the original scan's target host (enforced server-side).
type PayloadDraft struct {
	FindingID   string      `json:"finding_id"`
	Method      string      `json:"method"`
	URL         string      `json:"url"`
	Headers     [][2]string `json:"headers,omitempty"`
	Body        string      `json:"body,omitempty"`
	Explanation string      `json:"explanation"`
	Variation   string      `json:"variation,omitempty"`    // what changed vs the recorded request
	ExpectTrue  string      `json:"expect_true,omitempty"`  // what a real hit looks like
	ExpectFalse string      `json:"expect_false,omitempty"` // what a false positive looks like
	SafetyNote  string      `json:"safety_note,omitempty"`
	// Repeat is computed by the drafter, not the model: true when the draft
	// is byte-equivalent to the request the scanner already recorded. A
	// repeat is only accepted with a stated reason (verification re-fetch).
	Repeat    bool   `json:"repeat,omitempty"`
	Model     string `json:"model"`
	PromptVer int    `json:"prompt_version"`
}

// PlanStep is one suggested MANUAL check for the analyst. The planner can
// never execute anything - steps are text the operator chooses to act on.
type PlanStep struct {
	Title    string `json:"title"`
	Why      string `json:"why"`
	How      string `json:"how,omitempty"`   // concrete manual check idea
	Focus    string `json:"focus,omitempty"` // asset or area, advisory only
	Priority int    `json:"priority"`        // 1 (nice to know) .. 5 (do first)
}

// NextStepPlan is the advisory post-scan plan. It lives in the scan's
// metadata (key ai_plan) so deleting it never touches findings.
type NextStepPlan struct {
	ScanID    string     `json:"scan_id"`
	Model     string     `json:"model"`
	PromptVer int        `json:"prompt_version"`
	Summary   string     `json:"summary"`
	Steps     []PlanStep `json:"steps"`
	CreatedAt time.Time  `json:"created_at"`
}

// Scrape annotation kinds.
const (
	ScrapeKindPage   = "page"
	ScrapeKindBundle = "bundle"
	ScrapeKindAPI    = "apipath"
)

// ScrapeAnnotation is one advisory label for a scraped page, JS bundle, or
// API path. Same contract as FindingAnalysis: a second opinion with
// provenance, never a verdict.
type ScrapeAnnotation struct {
	ScrapeID  string            `json:"scrape_id"`
	Kind      string            `json:"kind"` // page | bundle | apipath
	Ref       string            `json:"ref"`  // page/bundle URL or API path
	Label     string            `json:"label"`
	Summary   string            `json:"summary"`
	Interest  int               `json:"interest"` // 1 (boilerplate) .. 5 (direct security relevance)
	Data      map[string]string `json:"data,omitempty"`
	Model     string            `json:"model"`
	PromptVer int               `json:"prompt_version"`
	CreatedAt time.Time         `json:"created_at"`
}

// FindingAnalysis is one advisory AI annotation for a finding. Everything in
// here is provenance-tracked and must be treated as a second opinion.
type FindingAnalysis struct {
	FindingID    string     `json:"finding_id"`
	Model        string     `json:"model"`
	PromptVer    int        `json:"prompt_version"`
	Pass         string     `json:"pass,omitempty"` // default | deep
	Assessment   Assessment `json:"assessment"`
	Priority     int        `json:"priority"`   // model's suggested urgency 1..5
	Confidence   float64    `json:"confidence"` // model's own confidence 0..1
	Why          string     `json:"why"`
	NextChecks   []string   `json:"next_checks,omitempty"`
	ReportNote   string     `json:"report_note,omitempty"`
	EvidenceRefs []string   `json:"evidence_refs,omitempty"`
	AnalyzedAt   time.Time  `json:"analyzed_at"`
}

// ChainPromptVersion pins the attack-chain prompt contract.
const ChainPromptVersion = 1

// AIChain is the advisory breach-path analysis for one scan: how individually
// smaller findings combine into a higher-impact path. Advisory only - it
// never changes any finding's verdict, severity or confidence, and it only
// ever references findings the scan actually recorded.
type AIChain struct {
	ScanID        string        `json:"scan_id"`
	Paths         []AIChainPath `json:"paths,omitempty"`
	Model         string        `json:"model,omitempty"`
	PromptVersion int           `json:"prompt_version"`
	CreatedAt     time.Time     `json:"created_at"`
}

// AIChainPath is one ordered breach path: a sequence of steps, each using a
// recorded finding, ending in a stated impact.
type AIChainPath struct {
	Title  string        `json:"title"`
	Impact string        `json:"impact,omitempty"`
	Steps  []AIChainStep `json:"steps,omitempty"`
}

// AIChainStep is one move in a path: the finding it uses and what the attacker
// does with it.
type AIChainStep struct {
	Finding string `json:"finding"`          // the recorded finding's title
	Action  string `json:"action,omitempty"` // what chaining it achieves
}
