package evidence

// The verification path (invariant 5) and the retest loop (inventory 50/51).

import (
	"context"
	"fmt"
	"log"
	"strings"

	"github.com/IloveSinigang666/zerqon/internal/graph"
	"github.com/IloveSinigang666/zerqon/internal/remediation"
	"github.com/IloveSinigang666/zerqon/internal/traffic"
)

// Verifier binds evidence to findings and decides verdicts. Agents never set
// a verdict; they submit candidates with proof pointers.
type Verifier struct {
	store   Store
	traffic traffic.Store
	graph   *graph.Service // optional: links findings to their URL asset
}

// NewVerifier wires the verification path. graph may be nil (asset linking
// is skipped).
func NewVerifier(store Store, trafficStore traffic.Store, g *graph.Service) *Verifier {
	return &Verifier{store: store, traffic: trafficStore, graph: g}
}

// Store exposes the repository for the console.
func (v *Verifier) Store() Store { return v.store }

// QuotePresent reports whether quote survives verbatim in the DECODED
// response body of the bound traffic record.
func QuotePresent(ctx context.Context, trafficStore traffic.Store, trafficID, quote string) (bool, error) {
	if strings.TrimSpace(quote) == "" {
		return false, fmt.Errorf("evidence: empty quote")
	}
	_, _, rawResp, err := trafficStore.Get(ctx, trafficID)
	if err != nil {
		return false, err
	}
	body, _, err := traffic.ResponseBody(rawResp) // gzip/deflate decoded first
	if err != nil {
		return false, err
	}
	return strings.Contains(string(body), quote), nil
}

// Verify evaluates every evidence row of a finding and, only when at least
// one row is a bound request/response whose decoded body carries the quote
// verbatim, upgrades the verdict to verified. Anything else stays suspected.
func (v *Verifier) Verify(ctx context.Context, findingID string) (bool, error) {
	f, err := v.store.GetFinding(ctx, findingID)
	if err != nil {
		return false, err
	}
	rows, err := v.store.ListEvidence(ctx, findingID)
	if err != nil {
		return false, err
	}
	verified := false
	for _, ev := range rows {
		switch {
		case ev.TrafficID == "" || strings.TrimSpace(ev.Quote) == "":
			_ = v.store.SetEvidenceStatus(ctx, ev.ID, VerifyUnverified, "no bound traffic or quote")
		default:
			ok, err := QuotePresent(ctx, v.traffic, ev.TrafficID, ev.Quote)
			switch {
			case err != nil:
				_ = v.store.SetEvidenceStatus(ctx, ev.ID, VerifyFailed, err.Error())
			case ok:
				_ = v.store.SetEvidenceStatus(ctx, ev.ID, VerifyVerified, "")
				verified = true
			default:
				_ = v.store.SetEvidenceStatus(ctx, ev.ID, VerifyFailed, "quote not present in decoded response")
			}
		}
	}
	if verified {
		_ = v.store.SetFindingVerdict(ctx, findingID, VerdictVerified)
	}
	_ = f // verdict otherwise untouched: agents' claims never self-upgrade
	return verified, nil
}

// Bind attaches one proof to a finding and verifies it immediately. It
// returns the evidence id and whether it proved the finding.
func (v *Verifier) Bind(ctx context.Context, findingID, trafficID, quote string, poe POE, note string) (string, bool, error) {
	f, err := v.store.GetFinding(ctx, findingID)
	if err != nil {
		return "", false, err
	}
	ev := &Evidence{
		TaskID:    f.TaskID,
		FindingID: findingID,
		TrafficID: trafficID,
		Quote:     quote,
		POE:       poe,
		Note:      note,
	}
	if err := v.store.AddEvidence(ctx, ev); err != nil {
		return "", false, err
	}
	ok, err := v.Verify(ctx, findingID)
	if err != nil {
		return ev.ID, false, err
	}
	return ev.ID, ok, nil
}

// Retest runs one retest check and applies the lifecycle:
//
//	still_reproducible -> finding stays open, retest evidence recorded
//	fixed              -> finding auto-closes as fixed (original evidence preserved)
//	cannot_confirm     -> recorded, no status change
//
// The check callback is where the sandbox re-exchanges the request (P4);
// Phase 2 accepts any reproduction probe.
func (v *Verifier) Retest(ctx context.Context, findingID string, check func(ctx context.Context) (bool, error)) (RetestOutcome, error) {
	f, err := v.store.GetFinding(ctx, findingID)
	if err != nil {
		return "", err
	}
	reproduces, err := check(ctx)
	var outcome RetestOutcome
	switch {
	case err != nil:
		outcome = RetestCannotConfirm
	case reproduces:
		outcome = RetestStillReproducible
	default:
		outcome = RetestFixed
	}
	_ = v.store.AddEvidence(ctx, &Evidence{
		TaskID:    f.TaskID,
		FindingID: findingID,
		POE:       POERetest,
		Quote:     "",
		Note:      string(outcome),
	})
	switch outcome {
	case RetestFixed:
		if err := v.store.SetFindingStatus(ctx, findingID, StatusFixed); err != nil {
			return outcome, err
		}
	case RetestStillReproducible:
		// keep open; the original evidence stays untouched
	case RetestCannotConfirm:
		// recorded only
	}
	return outcome, nil
}

// ReportSpec is an agent's finding candidate: a claim plus proof pointers.
// The verifier owns everything the program computes (fingerprint, verdict).
// Remediation is the author's fix text (tool module or agent); when empty,
// the server resolves a catalog/generic recommendation so every finding
// carries a non-empty, labeled fix.
type ReportSpec struct {
	TaskID            string
	IntentID          string
	CompanyID         string
	Module            string
	Title             string
	Severity          Severity
	Detail            string
	Remediation       string
	RemediationSource string
	URL               string
	TrafficID         string
	Quote             string
	POE               POE
}

// Report is the agents' single entry point: it dedups by program-computed
// fingerprint, binds the supplied proof, verifies it, and links the URL's
// asset. The returned verdict is the program's, never the agent's.
func (v *Verifier) Report(ctx context.Context, spec *ReportSpec) (*Finding, bool, error) {
	if spec == nil || spec.Title == "" {
		return nil, false, fmt.Errorf("evidence: finding needs a title")
	}
	severity := spec.Severity
	if severity == "" {
		severity = SevMedium
	}
	remediationText, remediationSource := spec.Remediation, spec.RemediationSource
	if strings.TrimSpace(remediationText) == "" {
		remediationText, remediationSource = remediation.Resolve(spec.Module, spec.Title, "", spec.URL)
	} else if strings.TrimSpace(remediationSource) == "" {
		if remediation.IsAgentModule(spec.Module) {
			remediationSource = remediation.SourceAI
		} else {
			remediationSource = remediation.SourceTool
		}
	}
	f := &Finding{
		TaskID:            spec.TaskID,
		IntentID:          spec.IntentID,
		Title:             spec.Title,
		Severity:          severity,
		Verdict:           VerdictSuspected, // agents never grant verified
		Description:       spec.Detail,
		Remediation:       remediationText,
		RemediationSource: remediationSource,
		Module:            spec.Module,
		URL:               spec.URL,
		Fingerprint:       Fingerprint(spec.Module, spec.URL, spec.Title),
	}
	id, _, err := v.store.AddFinding(ctx, f)
	if err != nil {
		return nil, false, err
	}
	// Link the finding to its URL asset when the graph knows the host.
	if v.graph != nil && spec.URL != "" {
		if asset, _, err := v.graph.Observe(ctx, spec.TaskID, spec.CompanyID, spec.URL); err == nil && asset != nil {
			_ = v.store.LinkAsset(ctx, id, asset.ID)
		} else if err != nil {
			log.Printf("evidence: asset link %s: %v", spec.URL, err)
		}
	}
	verified := false
	if spec.TrafficID != "" && spec.Quote != "" {
		if _, ok, err := v.Bind(ctx, id, spec.TrafficID, spec.Quote, spec.POE, ""); err != nil {
			log.Printf("evidence: bind %s: %v", id, err)
		} else {
			verified = ok
		}
	}
	final, err := v.store.GetFinding(ctx, id)
	if err != nil {
		return nil, verified, err
	}
	return final, verified, nil
}
