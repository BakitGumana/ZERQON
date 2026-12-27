// Package evidence owns v2 findings and their proof (invariant 5): a finding
// is "verified" only with a bound request/response and a verbatim quote that
// is present in the decoded response body. Agents may report candidates;
// this package decides what they are worth.
package evidence

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"time"
)

// Verdict is a finding's proof level. "verified" is program-granted only.
type Verdict string

const (
	VerdictSuspected    Verdict = "suspected"
	VerdictVerified     Verdict = "verified"
	VerdictFiltered     Verdict = "filtered"
	VerdictInconclusive Verdict = "inconclusive"
)

// Status is a finding's triage state.
type Status string

const (
	StatusOpen          Status = "open"
	StatusConfirmed     Status = "confirmed"
	StatusFalsePositive Status = "false_positive"
	StatusFixed         Status = "fixed"
	StatusIgnored       Status = "ignored"
)

// VerifyStatus is one evidence row's proof outcome.
type VerifyStatus string

const (
	VerifyUnverified VerifyStatus = "unverified"
	VerifyVerified   VerifyStatus = "verified"
	VerifyFailed     VerifyStatus = "failed"
)

// POE (proof of evidence) kinds, worst to best.
type POE string

const (
	POEManual            POE = "manual"
	POEResponseHeader    POE = "response_header"
	POEResponseBodyQuote POE = "response_body_quote"
	POERetest            POE = "retest"
	// POEControl marks a NEGATIVE-CONTROL row: a benign exchange on the
	// same route whose response must NOT carry the quote for the finding
	// to verify (Phase 1.3 - a single matched request proves nothing on a
	// static page).
	POEControl POE = "control"
)

// Severity levels shared with the v1 scanner's vocabulary.
type Severity string

const (
	SevCritical Severity = "critical"
	SevHigh     Severity = "high"
	SevMedium   Severity = "medium"
	SevLow      Severity = "low"
	SevInfo     Severity = "info"
)

// Finding is one v2 finding row. Fingerprint is computed by the program from
// the finding's identity, never accepted from a model.
type Finding struct {
	ID          string   `json:"id"`
	TaskID      string   `json:"task_id"`
	IntentID    string   `json:"intent_id,omitempty"`
	Title       string   `json:"title"`
	Severity    Severity `json:"severity"`
	Verdict     Verdict  `json:"verdict"`
	Confidence  float64  `json:"confidence"`
	Description string   `json:"description,omitempty"`
	Remediation string   `json:"remediation,omitempty"`
	// RemediationSource labels where the fix came from: remediation.SourceTool,
	// SourceAI, SourceCatalog or SourceGeneric. Empty on rows written before
	// the label existed (the projection derives it from the module).
	RemediationSource string    `json:"remediation_source,omitempty"`
	Module            string    `json:"module,omitempty"`
	URL               string    `json:"url,omitempty"`
	Fingerprint       string    `json:"fingerprint"`
	Status            Status    `json:"status"`
	CreatedAt         time.Time `json:"created_at"`
	UpdatedAt         time.Time `json:"updated_at"`
}

// Evidence binds one proof to a finding. An ATTACK row (Control=false) is a
// bound TrafficID plus a Quote that survives verbatim in the decoded response
// body; a CONTROL row (Control=true, POEControl) is a benign exchange on the
// same route whose response must NOT carry the quote. The verdict path to
// verified requires BOTH: the matched attack AND the clean control
// (Phase 1.3, negative-control verification - invariant 5 stays, and a static
// page or cached error that echoes everything can no longer verify a claim).
type Evidence struct {
	ID           string       `json:"id"`
	TaskID       string       `json:"task_id"`
	FindingID    string       `json:"finding_id"`
	TrafficID    string       `json:"traffic_id,omitempty"`
	Quote        string       `json:"quote,omitempty"`
	POE          POE          `json:"poe,omitempty"`
	VerifyStatus VerifyStatus `json:"verify_status"`
	Note         string       `json:"note,omitempty"`
	// Control marks a negative-control row: its exchange is the benign
	// baseline the attack row is diffed against.
	Control   bool      `json:"control,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

// RetestOutcome is the retest loop's verdict for one check.
type RetestOutcome string

const (
	RetestStillReproducible RetestOutcome = "still_reproducible"
	RetestFixed             RetestOutcome = "fixed"
	RetestCannotConfirm     RetestOutcome = "cannot_confirm"
)

// ErrNotFound is returned for unknown findings or evidence rows.
var ErrNotFound = errors.New("evidence: not found")

// Store persists findings and evidence for the engine.
type Store interface {
	// AddFinding inserts or dedups by (task, fingerprint). It returns the
	// finding id and whether it is new.
	AddFinding(ctx context.Context, f *Finding) (string, bool, error)
	GetFinding(ctx context.Context, id string) (*Finding, error)
	ListFindings(ctx context.Context, taskID string, limit int) ([]Finding, error)
	SetFindingVerdict(ctx context.Context, id string, verdict Verdict) error
	SetFindingStatus(ctx context.Context, id string, status Status) error
	// SetFindingEvidenceNote replaces a program-owned counterevidence
	// block in the finding's description (kind: "impact" | "decoy"; empty
	// note clears that kind's block). Idempotent: each block is identified
	// by its labeled prefix, so the kinds never clobber each other.
	SetFindingEvidenceNote(ctx context.Context, id string, kind, note string) error
	LinkAsset(ctx context.Context, findingID, assetID string) error

	AddEvidence(ctx context.Context, e *Evidence) error
	GetEvidence(ctx context.Context, id string) (*Evidence, error)
	ListEvidence(ctx context.Context, findingID string) ([]Evidence, error)
	SetEvidenceStatus(ctx context.Context, id string, status VerifyStatus, note string) error
	// BoundTrafficIDs returns every traffic id an evidence row references
	// - the retention sweeper's protection set (bound evidence never
	// loses its exchange).
	BoundTrafficIDs(ctx context.Context) (map[string]bool, error)
}

// Fingerprint is the program's dedup identity: module + normalized URL path
// + lowercased title. Two agents reporting the same thing in different words
// land on one row; the same words about a different URL stay distinct.
func Fingerprint(module, rawURL, title string) string {
	h := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(module)) + "|" +
		normalizeURL(rawURL) + "|" + strings.ToLower(strings.TrimSpace(title))))
	return hex.EncodeToString(h[:])
}

func normalizeURL(rawURL string) string {
	u := strings.TrimSpace(rawURL)
	if i := strings.IndexAny(u, "?#"); i >= 0 {
		u = u[:i]
	}
	return strings.TrimRight(u, "/")
}
