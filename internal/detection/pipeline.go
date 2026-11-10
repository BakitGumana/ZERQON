package detection

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"

	"github.com/IloveSinigang666/roastmywebsite/internal/core"
	"github.com/IloveSinigang666/roastmywebsite/internal/storage"
)

// Thresholds for verdict decisions.
const (
	fpSimilarity    = 0.95 // payload ≈ baseline → soft-404 / false positive
	reproSimilarity = 0.90 // re-send must resemble the original payload
)

// Confidence model: modules supply a Prior (their method's own calibrated
// certainty); the pipeline blends it with request-level signals.
const (
	wSimDelta    = 0.45 // how different the payload is from the baseline
	wRepro       = 0.35 // reproducibility across re-send rounds
	wStatusDelta = 0.20 // payload status differs from baseline status

	defaultPrior       = 0.75 // neutral when a module doesn't set one
	deterministicPrior = 0.95 // deterministic checks are conclusive

	verdictVuln      = 0.70 // confidence ≥ this + full reproducibility → vulnerable
	verdictSuspected = 0.50 // confidence ≥ this → suspected
)

// TriageLookup is the triage-memory read side (satisfied by storage.Store).
type TriageLookup interface {
	TriageStatus(fingerprint string) (string, error)
}

// Sink implements core.FindingSink with full verification. It is what
// production scans wire in place of the v1 per-module self-reporting.
type Sink struct {
	Store        *storage.Store // nil in tests: findings are returned, not persisted
	ScanID       string
	Bus          *core.EventBus
	VerifyRounds int
	Triage       TriageLookup
	OnFinding    func(*core.Finding) // optional observer (tests, API)

	suppressReason string
}

// AddFinding verifies a candidate and, when warranted, returns the finding
// (and persists it when a store is attached).
func (s *Sink) AddFinding(ctx context.Context, mc *core.ModuleContext, cand *core.Candidate) error {
	if cand.ID == "" {
		cand.ID = uuid.NewString()
	}
	f, suppressed, err := s.verify(ctx, mc, cand)
	if err != nil {
		return err
	}
	if suppressed {
		if s.Bus != nil {
			s.Bus.Publish(core.Event{
				Kind: core.EventCandidate, Module: cand.Module,
				Message: "suppressed: " + cand.Title, Data: map[string]any{"reason": s.suppressReason},
			})
		}
		return nil
	}
	if f == nil {
		return nil
	}
	if s.Store != nil {
		if err := s.Store.AddFinding(f); err != nil {
			return fmt.Errorf("detection: persist finding: %w", err)
		}
	}
	if s.OnFinding != nil {
		s.OnFinding(f)
	}
	if s.Bus != nil {
		s.Bus.Publish(core.Event{
			Kind: core.EventFinding, Module: cand.Module, ScanID: s.ScanID,
			Message: f.Title,
			Data:    map[string]any{"finding": f},
		})
	}
	return nil
}

// verify runs the full pipeline. Returns (finding, suppressed, err).
func (s *Sink) verify(ctx context.Context, mc *core.ModuleContext, cand *core.Candidate) (*core.Finding, bool, error) {
	// 1. Triage memory: an FP the user marked previously stays suppressed.
	if s.Triage != nil {
		if status, err := s.Triage.TriageStatus(cand.Fingerprint()); err == nil && status == "false_positive" {
			s.suppressReason = "triage memory (marked false positive)"
			return nil, true, nil
		}
	}

	// 2. Deterministic checks (missing header, exposed unique file, …):
	//    single observation is conclusive by construction.
	if cand.Deterministic {
		if waf := DetectWAF(cand.Payload); waf != nil && waf.Blocked {
			return s.build(cand, core.VerdictFiltered, 0.30, waf), false, nil
		}
		prior := cand.Prior
		if prior <= 0 {
			prior = deterministicPrior
		}
		return s.build(cand, core.VerdictVulnerable, prior, nil), false, nil
	}

	// 3. Baseline vs payload similarity on normalized bodies.
	// Candidates without a baseline (self-evident responses) skip the
	// soft-404 comparison; similarity counts as maximal difference.
	sim := 0.0
	sameStatus := false
	var pay string
	if cand.Baseline != nil {
		base := Normalize(cand.Baseline.Body)
		pay = Normalize(cand.Payload.Body)
		sim = Similarity(base, pay)
		sameStatus = cand.Payload.Status == cand.Baseline.Status
		if sim > fpSimilarity && !cand.SimilarOK {
			// Payload indistinguishable from baseline: soft-404 / custom 404
			// served for a missing path, regardless of status code.
			// SimilarOK opts out: for cache deception the identical body IS the signal.
			s.suppressReason = "soft-404: payload indistinguishable from baseline"
			return nil, true, nil
		}
	} else {
		pay = Normalize(cand.Payload.Body)
	}

	// 4. WAF interaction → honest "filtered", never "vulnerable".
	waf := DetectWAF(cand.Payload)
	if waf != nil && waf.Blocked {
		return s.build(cand, core.VerdictFiltered, 0.30, waf), false, nil
	}

	// 5. Reproducibility: re-send the payload probe and require it to
	//    reproduce. Non-deterministic servers → inconclusive.
	rounds := s.VerifyRounds
	matched := 0
	if rounds > 0 && cand.Resend != nil {
		for i := 0; i < rounds; i++ {
			resp, err := cand.Resend(ctx)
			if err != nil {
				return s.build(cand, core.VerdictInconclusive, 0.25, nil), false, nil
			}
			if resp.Status == cand.Payload.Status &&
				Similarity(Normalize(resp.Body), pay) >= reproSimilarity {
				matched++
			}
		}
	}
	reproRatio := 0.0
	if rounds > 0 {
		reproRatio = float64(matched) / float64(rounds)
	}

	// 6. Calibrated confidence: blend module prior with request signals.
	simDelta := 1 - sim
	statusDelta := 0.0
	if !sameStatus {
		statusDelta = 1
	}
	signals := wSimDelta*simDelta + wRepro*reproRatio + wStatusDelta*statusDelta
	prior := cand.Prior
	if prior <= 0 {
		prior = defaultPrior
	}
	confidence := 0.5*signals + 0.5*prior
	if confidence > 1 {
		confidence = 1
	}

	var verdict core.Verdict
	switch {
	case rounds > 0 && reproRatio < 1:
		verdict = core.VerdictInconclusive // unstable server: never assert
	case confidence >= verdictVuln:
		verdict = core.VerdictVulnerable
	case confidence >= verdictSuspected:
		verdict = core.VerdictSuspected
	default:
		verdict = core.VerdictInconclusive
	}
	return s.build(cand, verdict, confidence, waf), false, nil
}

// suppressReason records why the last candidate was suppressed (for events).

func (s *Sink) build(cand *core.Candidate, verdict core.Verdict, confidence float64, waf *WAF) *core.Finding {
	f := &core.Finding{
		ID:          cand.ID,
		ScanID:      s.ScanID,
		Title:       cand.Title,
		Severity:    cand.Severity,
		Verdict:     verdict,
		Confidence:  confidence,
		Asset:       cand.Asset,
		Module:      cand.Module,
		Description: cand.Description,
		Remediation: cand.Remediation,
		References:  cand.References,
		CVE:         cand.CVE,
		CWE:         cand.CWE,
		Tags:        cand.Tags,
		Fingerprint: cand.Fingerprint(),
		CreatedAt:   time.Now(),
	}

	if cand.Baseline != nil && cand.Payload != nil {
		f.Evidence = append(f.Evidence, core.Evidence{
			Kind:    "diff",
			Content: UnifiedDiff(Normalize(cand.Baseline.Body), Normalize(cand.Payload.Body)),
			Metadata: map[string]string{
				"baseline_status": fmt.Sprint(cand.Baseline.Status),
				"payload_status":  fmt.Sprint(cand.Payload.Status),
			},
		})
	}
	if cand.URL != "" {
		f.Evidence = append(f.Evidence, core.Evidence{Kind: "note", Content: "probe URL: " + cand.URL})
	}
	if waf != nil {
		f.Tags = append(f.Tags, "waf:"+waf.Name)
		f.Evidence = append(f.Evidence, core.Evidence{
			Kind:    "note",
			Content: fmt.Sprintf("WAF detected: %s (blocked=%v)", waf.Name, waf.Blocked),
		})
	}
	return f
}
