package core

import (
	"context"
	"crypto/sha256"
	"encoding/hex"

	"github.com/google/uuid"
)

// Probe mirrors a check's response shape for the pipeline.
// (Defined in models.go; here we build the candidate contract.)

// Candidate is a raw detection emitted by a module BEFORE verification.
// The detection pipeline (internal/detection) turns it into a Finding —
// or honestly reports it as inconclusive/filtered.
type Candidate struct {
	ID          string
	Module      string
	Title       string
	Severity    Severity
	Asset       string
	URL         string
	Description string
	Remediation string
	References  []string
	CVE         string
	CWE         string
	Tags        []string

	// Proof material for the pipeline to verify with.
	//
	// Baseline is the control observation (e.g. a soft-404 fetch of a
	// random path, or the benign response before injection). Payload is
	// the flagged observation. Resend, when non-nil, re-fires the payload
	// probe for reproducibility checking. Deterministic marks checks whose
	// result does not depend on server state (e.g. missing security
	// header, exposed file with unique content) — they skip re-send rounds.
	Baseline      *Probe
	Payload       *Probe
	Resend        func(ctx context.Context) (*Probe, error)
	// RefetchBaseline, when non-nil, lets the pipeline INDEPENDENTLY re-fetch
	// the control observation before trusting the module-supplied Baseline
	// (v4 A3, H-02/H-30): a wrong or stale module baseline can no longer be
	// laundered into a confident diff. The pipeline compares the fresh fetch
	// against the supplied one and discards the supplied one on disagreement.
	RefetchBaseline func(ctx context.Context) (*Probe, error)
	Deterministic   bool

	// Kind is a stable classifier, e.g. "sqli-error", "exposed-file",
	// "missing-header". Part of the fingerprint.
	Kind string

	// Prior is the module's own calibrated confidence (0..1) for this
	// detection method, blended with the pipeline's request signals.
	// 0 = neutral default.
	Prior float64

	// SimilarOK marks checks where the payload matching the baseline body
	// is itself the signal (cache deception), disabling soft-404 suppression.
	SimilarOK bool

	// Reasoning is the module's case-file for THIS finding: the hypothesis,
	// the discriminating observations, and the conclusion. The pipeline
	// stores these as reasoning-kind evidence so the console can show WHY
	// the finding is believed.
	Reasoning []string
}

// Fingerprint returns a stable hash identifying this issue INSTANCE.
// Granular by construction (audit M-3): the Kind field already carries the
// parameter/variant name for param-driven findings ("sqli-error:id" vs
// "sqli-error:search"), so sibling issues on one asset hash differently.
// Deterministic across scans so triage memory works.
func (c *Candidate) Fingerprint() string {
	h := sha256.Sum256([]byte(c.Module + "|" + c.Asset + "|" + c.Kind))
	return hex.EncodeToString(h[:])[:24]
}

// FindingSink receives verified findings.
type FindingSink interface {
	AddFinding(ctx context.Context, mc *ModuleContext, cand *Candidate) error
}

// DirectFindingSink is a pass-through sink used only in tests. Production
// scans always go through the verification pipeline.
type DirectFindingSink struct{}

// AddFinding implements FindingSink without verification.
func (d *DirectFindingSink) AddFinding(ctx context.Context, mc *ModuleContext, cand *Candidate) error {
	return nil
}

// newUUID is a tiny helper for candidates without an ID.
func newUUID() string { return uuid.NewString() }
