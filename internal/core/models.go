// Package core defines the shared data model for scan results.
//
// Ported from the Python v1 pydantic models (core/models.py) with the
// v2 additions: explicit Verdict and calibrated Confidence.
package core

import (
	"net/http"
	"time"
)

// Severity of a finding.
type Severity string

const (
	SevCritical Severity = "critical"
	SevHigh     Severity = "high"
	SevMedium   Severity = "medium"
	SevLow      Severity = "low"
	SevInfo     Severity = "info"
)

// SeverityRank orders severities for sorting (higher = more severe).
var SeverityRank = map[Severity]int{
	SevCritical: 5,
	SevHigh:     4,
	SevMedium:   3,
	SevLow:      2,
	SevInfo:     1,
}

// Verdict is the verification engine's honest assessment of a candidate
// finding. "inconclusive" and "filtered" must never be reported as
// "vulnerable" - this is the core of the false-positive reduction goal.
type Verdict string

const (
	VerdictVulnerable   Verdict = "vulnerable"
	VerdictSuspected    Verdict = "suspected"
	VerdictInconclusive Verdict = "inconclusive"
	VerdictFiltered     Verdict = "filtered" // WAF interacted with / blocked the probe
)

// Probe is a captured HTTP exchange result used as detection evidence.
type Probe struct {
	Status  int         `json:"status"`
	Headers http.Header `json:"-"`
	Body    string      `json:"body"`
}

// Evidence is a piece of supporting material attached to a finding.
type Evidence struct {
	Kind     string            `json:"kind"` // request | response | diff | note | timeline
	Content  string            `json:"content"`
	Metadata map[string]string `json:"metadata,omitempty"`
}

// Asset is a discovered host/subdomain/endpoint/technology.
type Asset struct {
	Value     string            `json:"value"`
	AssetType string            `json:"asset_type"` // subdomain | ip | port | url | tech | endpoint
	Source    string            `json:"source"`     // module that discovered it
	Metadata  map[string]string `json:"metadata,omitempty"`
}

// Finding is a verified (or honestly-uncertain) issue.
type Finding struct {
	ID          string     `json:"id"`
	ScanID      string     `json:"scan_id,omitempty"`
	Title       string     `json:"title"`
	Severity    Severity   `json:"severity"`
	Verdict     Verdict    `json:"verdict"`
	Confidence  float64    `json:"confidence"` // calibrated 0..1, set by the detection engine
	Asset       string     `json:"asset,omitempty"`
	Module      string     `json:"module"`
	Description string     `json:"description"`
	Remediation string     `json:"remediation,omitempty"`
	References  []string   `json:"references,omitempty"`
	CVE         string     `json:"cve,omitempty"`
	CWE         string     `json:"cwe,omitempty"`
	Tags        []string   `json:"tags,omitempty"`
	Fingerprint string     `json:"fingerprint"` // stable hash; used for cross-scan dedup + triage memory
	Evidence    []Evidence `json:"evidence,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
}

// ReachEntry is one candidate's (url, kind) for reachability accounting
// (v4 C3, H-09): which endpoints and parameter classes the scan actually
// probed. Defined in core so the engine (this package) can consume the
// sink's entries without an import cycle.
type ReachEntry struct {
	URL  string
	Kind string
}

// ScanResult is the top-level result of one scan.
type ScanResult struct {
	ID           string            `json:"id"`
	Target       string            `json:"target"`
	Mode         string            `json:"mode"`
	Mission      string            `json:"mission,omitempty"` // brain mission (Session 7); legacy scans map from Mode
	Status       string            `json:"status"`            // pending | running | completed | failed | cancelled
	StartedAt    time.Time         `json:"started_at"`
	FinishedAt   time.Time         `json:"finished_at,omitempty"`
	Requests     int64             `json:"requests"` // total budgeted HTTP requests made
	WorkspaceID  string            `json:"workspace_id,omitempty"`
	ParentScanID string            `json:"parent_scan_id,omitempty"` // analyst→pentester handoff lineage
	Settings     map[string]string `json:"settings,omitempty"`
}

// Counts summarizes severities/verdicts of a scan.
func (s *ScanResult) Counts(findings []Finding) map[string]int {
	counts := map[string]int{}
	for _, f := range findings {
		counts[string(f.Severity)]++
		counts["verdict:"+string(f.Verdict)]++
	}
	return counts
}
