package evidence

// The verification path (invariant 5) and the retest loop (inventory 50/51).

import (
	"context"
	"fmt"
	"log"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/BakitGumana/zerqon/internal/graph"
	"github.com/BakitGumana/zerqon/internal/remediation"
	"github.com/BakitGumana/zerqon/internal/traffic"
)

// Verifier binds evidence to findings and decides verdicts. Agents never set
// a verdict; they submit candidates with proof pointers.
type Verifier struct {
	store   Store
	traffic traffic.Store
	graph   *graph.Service // optional: links findings to their URL asset

	// relogin (optional): when set, a retest that proves nothing because the
	// captured login expired mints a fresh session through it and measures
	// again. The certificate path and RetestFindingAuto both honor it; the
	// console wires it directly. nil means no auto re-login.
	relogin ReloginFunc

	// decoy cache (Phase 2.4): per-task host suspicion memo, guarded by its
	// own mutex because Verify calls can arrive from several workers at
	// once. See cachedDecoyHosts.
	decoyMu       sync.Mutex
	decoyTaskID   string
	decoyTrafficN int
	decoyHosts    map[string]string
	decoyAt       time.Time
}

// NewVerifier wires the verification path. graph may be nil (asset linking
// is skipped).
func NewVerifier(store Store, trafficStore traffic.Store, g *graph.Service) *Verifier {
	return &Verifier{store: store, traffic: trafficStore, graph: g}
}

// Store exposes the repository for the console.
func (v *Verifier) Store() Store { return v.store }

// SetRelogin wires the optional auto re-login callback: a retest that proves
// nothing because the captured login expired then mints a fresh session
// through it and measures again. Honored by the certificate path and by
// RetestFindingAuto when it is not given an explicit callback.
func (v *Verifier) SetRelogin(r ReloginFunc) { v.relogin = r }

// QuotePresent reports whether quote survives verbatim in the DECODED
// response body of the bound traffic record. A body that redirects fetched
// from another host is an error: it is not this exchange's to quote.
func QuotePresent(ctx context.Context, trafficStore traffic.Store, trafficID, quote string) (bool, error) {
	if strings.TrimSpace(quote) == "" {
		return false, fmt.Errorf("evidence: empty quote")
	}
	rec, _, rawResp, err := trafficStore.Get(ctx, trafficID)
	if err != nil {
		return false, err
	}
	if err := strayed(rec); err != nil {
		return false, err
	}
	body, _, err := traffic.ResponseBody(rawResp) // gzip/deflate decoded first
	if err != nil {
		return false, err
	}
	return strings.Contains(string(body), quote), nil
}

// Verify evaluates every evidence row of a finding. The verdict path to
// verified is a DIFFERENTIAL (Phase 1.3, negative-control verification):
//
//   - at least one ATTACK row whose decoded response body carries the quote
//     verbatim, AND
//   - at least one CONTROL row that is comparable with that attack (see
//     incomparable) and whose decoded body does NOT carry the attack's quote.
//
// A single matched request proves nothing: a static page, a cached error or
// a global footer echoes every marker, and a write-enabled campaign must not
// act on that. Every comparable control must be clean - one that also carries
// the quote marks it as unreliable on that route and the finding stays
// suspected. A control that is not comparable counts neither way. Without any control row the quote match is still
// recorded per-row, but the finding never upgrades (policy applies to new
// reports; existing verified findings are never downgraded - Verify only
// upgrades).
func (v *Verifier) Verify(ctx context.Context, findingID string) (bool, error) {
	f, err := v.store.GetFinding(ctx, findingID)
	if err != nil {
		return false, err
	}
	rows, err := v.store.ListEvidence(ctx, findingID)
	if err != nil {
		return false, err
	}
	// Attack rows first: a control is judged against the attacks it backs.
	var attacks []Evidence
	for _, ev := range rows {
		if ev.Control {
			continue
		}
		if ev.TrafficID == "" || strings.TrimSpace(ev.Quote) == "" {
			_ = v.store.SetEvidenceStatus(ctx, ev.ID, VerifyUnverified, "no bound traffic or quote")
			continue
		}
		switch ok, err := QuotePresent(ctx, v.traffic, ev.TrafficID, ev.Quote); {
		case err != nil:
			_ = v.store.SetEvidenceStatus(ctx, ev.ID, VerifyFailed, err.Error())
		case !ok:
			_ = v.store.SetEvidenceStatus(ctx, ev.ID, VerifyFailed, "quote not present in decoded response")
		default:
			_ = v.store.SetEvidenceStatus(ctx, ev.ID, VerifyVerified, "")
			attacks = append(attacks, ev)
		}
	}
	clean, echoed := map[string]bool{}, map[string]bool{} // by attack row
	for _, ev := range rows {
		if !ev.Control {
			continue
		}
		status, note := v.judgeControl(ctx, ev, attacks, clean, echoed)
		_ = v.store.SetEvidenceStatus(ctx, ev.ID, status, note)
	}
	verified := slices.ContainsFunc(attacks, func(a Evidence) bool { return clean[a.ID] && !echoed[a.ID] })
	// Impact oracle (Phase 2.3): judge the claimed CLASS against the cited
	// exchanges before the upgrade stands. Refuse (every cited proof
	// contradicts the claim) withdraws the upgrade - the finding records
	// with the counterevidence note. Doubt records the note only: the
	// observation may be real, the class interpretation is the reporter's
	// to prove. Claims the oracle does not know, and reports without
	// readable cited exchanges, are left alone.
	if verdict, judged := v.checkImpact(ctx, f.Title, rows); judged {
		remark := verdict.refuse
		if remark == "" {
			remark = verdict.doubt
		}
		_ = v.store.SetFindingEvidenceNote(ctx, findingID, "impact", remark) // "" clears a stale note
		if verdict.refuse != "" && verified {
			verified = false
			_ = v.store.SetFindingVerdict(ctx, findingID, VerdictSuspected)
		}
	}
	// Decoy hygiene (Phase 2.4) hardened into an anti-honeypot gate
	// (inventory #8a): a honeypot can serve the attack response AND a
	// perfectly clean control - both written by the same model - so a
	// textbook differential alone cannot close a goal when EVERY cited
	// proof exchange sits on a host whose traffic reads as an LLM decoy.
	// The upgrade is WITHHELD - never a downgrade of an existing verdict:
	// when the finding was already verified before the host was flagged,
	// the verdict stands (Verify only upgrades) and the note is recorded
	// beside it. A fresh upgrade on a flagged host stays suspected until a
	// proof stands on an unflagged host or the operator judges it. A proof
	// that stands on an unflagged host clears the note.
	if reason := v.decoyCheck(ctx, f.TaskID, rows); reason != "" {
		_ = v.store.SetFindingEvidenceNote(ctx, findingID, "decoy", reason)
		if verified && f.Verdict != VerdictVerified {
			verified = false
			_ = v.store.SetFindingVerdict(ctx, findingID, VerdictSuspected)
		}
	} else {
		_ = v.store.SetFindingEvidenceNote(ctx, findingID, "decoy", "")
	}
	if verified {
		_ = v.store.SetFindingVerdict(ctx, findingID, VerdictVerified)
	}
	_ = f // verdict otherwise untouched: agents' claims never self-upgrade
	return verified, nil
}

// judgeControl checks one control row against every matched attack row, marking
// each attack it backs as clean and each one it echoes. It returns the row's
// own status and note.
func (v *Verifier) judgeControl(ctx context.Context, ev Evidence, attacks []Evidence, clean, echoed map[string]bool) (VerifyStatus, string) {
	if ev.TrafficID == "" || strings.TrimSpace(ev.Quote) == "" {
		return VerifyUnverified, "control row without bound traffic or quote"
	}
	if len(attacks) == 0 { // nothing to compare with yet: judge the row alone
		switch ok, err := QuotePresent(ctx, v.traffic, ev.TrafficID, ev.Quote); {
		case err != nil:
			return VerifyFailed, "control: " + err.Error()
		case ok:
			return VerifyFailed, controlEchoes
		}
		return VerifyUnverified, "quote absent from the control; no matching attack exchange is bound yet"
	}
	backs, echoes, problem := false, false, ""
	for _, a := range attacks {
		why, err := ControlProblem(ctx, v.traffic, a.TrafficID, ev.TrafficID, a.Quote)
		switch {
		case err != nil:
			problem = "control: " + err.Error()
		case why == "":
			clean[a.ID], backs = true, true
		case why == controlEchoes:
			echoed[a.ID], echoes = true, true
		default:
			problem = "not a usable control: " + why
		}
	}
	switch {
	case echoes:
		return VerifyFailed, controlEchoes
	case backs:
		return VerifyVerified, "negative control clean: quote absent from the benign response"
	}
	return VerifyFailed, problem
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

// BindControl attaches one NEGATIVE-CONTROL proof to a finding: the benign
// exchange on the same route the attack row is diffed against. The quote is
// the same marker; the control row verifies only when the marker is ABSENT
// from its response.
func (v *Verifier) BindControl(ctx context.Context, findingID, trafficID, quote, note string) (string, bool, error) {
	f, err := v.store.GetFinding(ctx, findingID)
	if err != nil {
		return "", false, err
	}
	ev := &Evidence{
		TaskID:    f.TaskID,
		FindingID: findingID,
		TrafficID: trafficID,
		Quote:     quote,
		POE:       POEControl,
		Control:   true,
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
//	still_reproducible -> finding stays open (a fixed one reopens), retest evidence recorded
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
	note := string(outcome)
	if err != nil {
		note += ": " + err.Error()
	}
	_ = v.store.AddEvidence(ctx, &Evidence{
		TaskID:    f.TaskID,
		FindingID: findingID,
		POE:       POERetest,
		Quote:     "",
		Note:      note,
	})
	switch outcome {
	case RetestFixed:
		if err := v.store.SetFindingStatus(ctx, findingID, StatusFixed); err != nil {
			return outcome, err
		}
	case RetestStillReproducible:
		// The bug is back (or was never gone): a finding closed as fixed
		// reopens. Any other triage state is the operator's.
		if f.Status == StatusFixed {
			if err := v.store.SetFindingStatus(ctx, findingID, StatusOpen); err != nil {
				return outcome, err
			}
		}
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
	// ControlTrafficID is the benign control exchange (same route, benign
	// value). A finding verifies only when the attack exchange carries the
	// quote AND this control exchange does not (Phase 1.3). Empty = no
	// control: the candidate records and its attack row may verify per-row,
	// but the finding's verdict stays suspected.
	ControlTrafficID string
}

// fullTrafficID resolves the short id an agent may cite to the stored one.
func (v *Verifier) fullTrafficID(ctx context.Context, id string) string {
	id = strings.TrimSpace(id)
	if id == "" || v.traffic == nil {
		return id
	}
	if rec, _, _, err := v.traffic.Get(ctx, id); err == nil && rec != nil && rec.ID != "" {
		return rec.ID
	}
	return id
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
		// The control row binds first so a single Verify pass evaluates the
		// complete differential - one atomic verdict decision, not two.
		// A campaign re-reports its findings on every pass, so proof that is
		// already bound is only verified again, not added twice.
		attackID, controlID := v.fullTrafficID(ctx, spec.TrafficID), v.fullTrafficID(ctx, spec.ControlTrafficID)
		rows, err := v.store.ListEvidence(ctx, id)
		if err != nil {
			return nil, false, err
		}
		bound := func(trafficID string, control bool) bool {
			return slices.ContainsFunc(rows, func(e Evidence) bool {
				return e.TrafficID == trafficID && e.Control == control && e.Quote == spec.Quote
			})
		}
		if controlID != "" && !bound(controlID, true) {
			if _, _, cerr := v.BindControl(ctx, id, controlID, spec.Quote, ""); cerr != nil {
				log.Printf("evidence: bind control %s: %v", id, cerr)
			}
		}
		var ok bool
		if bound(attackID, false) {
			ok, err = v.Verify(ctx, id)
		} else {
			_, ok, err = v.Bind(ctx, id, attackID, spec.Quote, spec.POE, "")
		}
		if err != nil {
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
