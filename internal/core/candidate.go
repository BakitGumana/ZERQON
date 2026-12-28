package core

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strings"

	"github.com/google/uuid"
)

// Probe mirrors a check's response shape for the pipeline.
// (Defined in models.go; here we build the candidate contract.)

// Candidate is a raw detection emitted by a module BEFORE verification.
// The detection pipeline (internal/detection) turns it into a Finding -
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
	// header, exposed file with unique content) - they skip re-send rounds.
	Baseline *Probe
	Payload  *Probe
	Resend   func(ctx context.Context) (*Probe, error)
	// RefetchBaseline, when non-nil, lets the pipeline INDEPENDENTLY re-fetch
	// the control observation before trusting the module-supplied Baseline
	// (v4 A3, H-02/H-30): a wrong or stale module baseline can no longer be
	// laundered into a confident diff. The pipeline compares the fresh fetch
	// against the supplied one and discards the supplied one on disagreement.
	RefetchBaseline func(ctx context.Context) (*Probe, error)
	Deterministic   bool
	// Observation marks candidates that are confirmed informational
	// observations rather than exploit claims (e.g. a malformed PEM block).
	// The pipeline verifies the evidence deterministically but reports
	// VerdictInconclusive - severity stays, "vulnerable" is never asserted.
	Observation bool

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

// moduleFamily collapses module names into detection families for
// cross-module dedupe (v4 A5, H-76): two modules reporting the SAME class on
// the SAME asset are one finding with two evidence sources, not two rows.
// Different classes (SQLi vs NoSQLi on one param) stay separate - the Kind
// in the key keeps them apart.
var moduleFamily = map[string]string{
	"xss": "xss", "dom_xss": "xss", "stored_xss": "xss",
	"injection": "injection", "nosql": "injection", "ssti": "injection",
	"idor": "access-control", "mass_assign": "access-control", "bola": "access-control", "auth_matrix": "access-control",
	"ssrf": "ssrf", "ssrf_cloud": "ssrf",
	"cache_deception": "cache", "cache_poisoning": "cache",
	"host_header": "header", "header_refl": "header", "crlf": "header",
	"open_redirect": "redirect",
	"graphql":       "graphql", "api_discovery": "api",
	"csrf": "session", "session": "session", "auth": "session",
}

// Family maps a module name to its detection family (itself when unmapped).
func Family(module string) string {
	if f, ok := moduleFamily[module]; ok {
		return f
	}
	return module
}

// FindingFingerprint is the stable v1 finding identity for paths outside
// the detection pipeline (reconn exposures/secrets, exploiter reports):
// module + asset + a caller-supplied identity (usually the title). The
// storage layer dedups by (scan_id, fingerprint), so re-runs and repeated
// passes merge instead of piling up duplicate rows.
func FindingFingerprint(module, asset, identity string) string {
	h := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(module)) + "|" +
		strings.TrimSpace(asset) + "|" + strings.ToLower(strings.TrimSpace(identity))))
	return hex.EncodeToString(h[:])[:24]
}

// DedupeKey is the cross-module identity: family|asset|kind. Two modules in
// one family reporting the same class on the same asset collide here and
// merge into one finding with two evidence sources.
func (c *Candidate) DedupeKey() string {
	h := sha256.Sum256([]byte(Family(c.Module) + "|" + c.Asset + "|" + c.Kind))
	return hex.EncodeToString(h[:])[:24]
}

// RootCauseHint names the evidence FAMILY that proved the issue - the
// "why it's believed" one-liner for reports and triage.
func (c *Candidate) RootCauseHint() string {
	k := c.Kind
	switch {
	case strings.Contains(k, "oob"):
		return "out-of-band callback (server contacted attacker host)"
	case strings.Contains(k, "timing") || strings.Contains(k, "race"):
		return "response timing delta above the target's noise floor"
	case strings.Contains(k, "sqli") || strings.Contains(k, "nosql") || strings.Contains(k, "error"):
		return "error-based response delta (engine error surfaced on payload)"
	case strings.Contains(k, "xss") || strings.Contains(k, "reflect"):
		return "payload reflected in the response body"
	case strings.Contains(k, "header") || strings.Contains(k, "cors") || strings.Contains(k, "redirect") || strings.Contains(k, "cache"):
		return "response header evidence (unkeyed / attacker-controlled header)"
	case strings.Contains(k, "exposed") || strings.Contains(k, "missing"):
		return "structural observation (deterministic, single request)"
	default:
		return "response differential vs re-derived baseline"
	}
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
