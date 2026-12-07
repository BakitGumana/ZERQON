package detection

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/storage"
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
	// RecallMode (v4 C, "paranoid" profile, H-07/H-17): recall over
	// precision - soft-404 suppressions surface as filtered findings with
	// their reason instead of being dropped. Triage-memory suppressions
	// stay dropped in every mode: the operator decided those explicitly.
	RecallMode bool

	// cross-module dedupe (v4 A5, H-76): dedupeKey -> first finding's
	// fingerprint. Same class + asset from two modules = one row, two
	// evidence sources.
	dedupeMu sync.Mutex
	seen     map[string]string

	// kill counters (v4 C, H-16): how many candidates each stage declined.
	// The FN attribution question "why didn't I see X" is answered by these
	// numbers, not by guesswork.
	killMu    sync.Mutex
	kills     map[string]int64

	// reachability (v4 C3, H-09): every candidate's (url, kind) - the
	// exercised surface the reachability metric is computed from.
	reachMu sync.Mutex
	reach   map[string]core.ReachEntry
}

// recordKill counts one candidate declined at a named stage.
func (s *Sink) recordKill(stage string) {
	s.killMu.Lock()
	if s.kills == nil {
		s.kills = map[string]int64{}
	}
	s.kills[stage]++
	s.killMu.Unlock()
}

// KillCounters snapshots the per-stage decline counts (safe copy).
func (s *Sink) KillCounters() map[string]int64 {
	s.killMu.Lock()
	defer s.killMu.Unlock()
	out := make(map[string]int64, len(s.kills))
	for k, v := range s.kills {
		out[k] = v
	}
	return out
}

// reach tracks every candidate that went through verify (hits, filtered,
// suppressed alike - they all exercised the endpoint). Entries are
// core.ReachEntry (defined in core to avoid an import cycle with engine).
func (s *Sink) recordReach(url, kind string) {
	if url == "" {
		return
	}
	s.reachMu.Lock()
	if s.reach == nil {
		s.reach = map[string]core.ReachEntry{}
	}
	s.reach[url+"|"+kind] = core.ReachEntry{URL: url, Kind: kind}
	s.reachMu.Unlock()
}

// ReachabilityEntries snapshots the probed surface.
func (s *Sink) ReachabilityEntries() []core.ReachEntry {
	s.reachMu.Lock()
	defer s.reachMu.Unlock()
	out := make([]core.ReachEntry, 0, len(s.reach))
	for _, e := range s.reach {
		out = append(out, e)
	}
	return out
}

// KillCountersBus publishes the counters as a scan event (runners call this
// at scan end so the console can render the waterfall).
func (s *Sink) PublishKillCounters() {
	if s.Bus == nil {
		return
	}
	kills := s.KillCounters()
	if len(kills) == 0 {
		return
	}
	if s.Bus != nil {
		s.Bus.Publish(core.Event{
			Kind: core.EventCandidate, Module: "pipeline",
			Message: fmt.Sprintf("stage waterfall: %d candidates declined (soft-404 %d, waf %d, triage %d, repro %d, threshold %d, dedup %d, refetch %d)",
				totalKills(kills), kills["soft-404"], kills["waf-blocked"], kills["triage"],
				kills["repro-unstable"], kills["threshold"], kills["deduped"], kills["refetch-failed"]),
			Data: map[string]any{"kills": kills},
		})
	}
}

func totalKills(m map[string]int64) int64 {
	var t int64
	for _, v := range m {
		t += v
	}
	return t
}

// AddFinding verifies a candidate and, when warranted, returns the finding
// (and persists it when a store is attached).
func (s *Sink) AddFinding(ctx context.Context, mc *core.ModuleContext, cand *core.Candidate) error {
	if cand.ID == "" {
		cand.ID = uuid.NewString()
	}
	f, suppressed, reason, err := s.verify(ctx, mc, cand)
	if err != nil {
		return err
	}
	if suppressed {
		// v4 A2 (H-06): the tool never hides a finding from the operator —
		// every suppressed candidate is persisted for review/un-suppress.
		if s.Store != nil {
			if err := s.persistSuppressed(cand, reason); err != nil {
				// persistence is best-effort: never fail the scan (I1)
				if s.Bus != nil {
					s.Bus.Publish(core.Event{Kind: core.EventCandidate, Module: cand.Module,
						Message: "suppressed (not persisted): " + cand.Title,
						Data:    map[string]any{"reason": reason, "persist_error": err.Error()}})
				}
				return nil
			}
		}
		if s.Bus != nil {
			s.Bus.Publish(core.Event{
				Kind: core.EventCandidate, Module: cand.Module,
				Message: "suppressed: " + cand.Title, Data: map[string]any{"reason": reason},
			})
		}
		return nil
	}
	if f == nil {
		return nil
	}
	if s.Store != nil {
		// cross-module dedupe (v4 A5, H-76): same family+asset+class from a
		// second module merges into the first row instead of double-reporting
		key := cand.DedupeKey()
		s.dedupeMu.Lock()
		if s.seen == nil {
			s.seen = map[string]string{}
		}
		target, dup := s.seen[key]
		if !dup {
			s.seen[key] = f.Fingerprint
		}
		s.dedupeMu.Unlock()
		if dup {
			s.recordKill("deduped")
			if _, err := s.Store.MergeFinding(f, target); err != nil {
				return fmt.Errorf("detection: merge finding: %w", err)
			}
			if s.Bus != nil {
				s.Bus.Publish(core.Event{
					Kind: core.EventCandidate, Module: cand.Module,
					Message: "deduped: " + cand.Title,
					Data:    map[string]any{"reason": "same class+asset already reported (evidence merged)"},
				})
			}
			if s.OnFinding != nil {
				s.OnFinding(f)
			}
			return nil
		}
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
func (s *Sink) verify(ctx context.Context, mc *core.ModuleContext, cand *core.Candidate) (*core.Finding, bool, string, error) {
	// 0. reachability (v4 C3, H-09): every candidate presented to the
	// pipeline exercised its endpoint (the module fetched baseline+payload
	// before getting here) - this is the exercised surface.
	s.recordReach(cand.URL, cand.Kind)

	// 1. Triage memory: an FP the user marked previously stays suppressed.
	// In recall mode it STILL suppresses: the operator decided explicitly
	// (and TTL'd FPs re-arm themselves); the persisted suppressed row from
	// A2 keeps it visible.
	if s.Triage != nil {
		if status, err := s.Triage.TriageStatus(cand.Fingerprint()); err == nil && status == "false_positive" {
			s.recordKill("triage")
			return nil, true, "triage memory (marked false positive)", nil
		}
	}

	// 2. Deterministic checks (missing header, exposed unique file, …):
	//    single observation is conclusive by construction.
	if cand.Deterministic {
		if waf := DetectWAF(cand.Payload); waf != nil && waf.Blocked {
			reason := "waf-blocked"
			if !waf.Signature {
				reason = s.disambiguateBlock(cand)
			}
			return s.build(cand, core.VerdictFiltered, 0.30, waf, nil, ""), false, reason, nil
		}
		prior := cand.Prior
		if prior <= 0 {
			prior = deterministicPrior
		}
		// informational observation (private-key pass): the evidence is
		// confirmed, but the module asserts no exploit — never "vulnerable"
		if cand.Observation {
			return s.build(cand, core.VerdictInconclusive, prior, nil, nil,
				"informational observation - evidence confirmed, no exploit claimed"), false, "", nil
		}
		return s.build(cand, core.VerdictVulnerable, prior, nil, nil, ""), false, "", nil
	}

	// 2b. Baseline re-derivation (v4 A3, H-02/H-30): the module-supplied
	// baseline is a CLAIM, not a fact. When the module provides a re-fetch,
	// verify() pulls a fresh control observation and cross-checks: a supplied
	// baseline that disagrees with reality is discarded (fresh one wins) and
	// the finding is tagged baseline-rederived. Re-fetch failure is honest
	// inconclusive - never a confident verdict built on an unverifiable base.
	baselineRederived := false
	if cand.Baseline != nil && cand.RefetchBaseline != nil {
		fresh, ferr := cand.RefetchBaseline(ctx)
		if ferr != nil {
			s.recordKill("refetch-failed")
			if s.Bus != nil {
				s.Bus.Publish(core.Event{Kind: core.EventCandidate, Module: cand.Module,
					Message: "baseline re-fetch failed: " + cand.Title,
					Data:    map[string]any{"reason": ferr.Error()}})
			}
			return s.build(cand, core.VerdictInconclusive, 0.25, nil, nil,
				"inconclusive: baseline re-fetch failed ("+ferr.Error()+") - no verdict on an unverifiable base"), false, "", nil
		}
		if fresh != nil {
			supplied := SemanticNormalize(cand.Baseline.Body, nil)
			reFetched := SemanticNormalize(fresh.Body, nil)
			agree := fresh.Status == cand.Baseline.Status && Similarity(supplied, reFetched) >= 0.90
			if !agree {
				cand.Baseline = fresh
				baselineRederived = true
			}
		}
	}

	// 3. Baseline vs payload similarity on normalized bodies.
	// Candidates without a baseline (self-evident responses) skip the
	// soft-404 comparison; similarity counts as maximal difference.
	// Noise-aware: when the brain profiled this target, comparisons run on
	// semantically normalized bodies (the target's own measured churn is
	// masked) and the thresholds slide with the measured variance — a
	// server that changes 25% between identical fetches cannot judge with
	// a fixed 0.95 bar.
	dyn, variance := s.noiseContext(mc)
	fpSim, reproSimThresh := fpSimilarity, reproSimilarity
	if variance > 0.01 {
		fpSim, reproSimThresh = NoiseThresholds(variance)
	}
	norm := func(b string) string { return SemanticNormalize(b, dyn) }
	sim := 0.0
	sameStatus := false
	var pay string
	if cand.Baseline != nil {
		base := norm(cand.Baseline.Body)
		pay = norm(cand.Payload.Body)
		sim = Similarity(base, pay)
		sameStatus = cand.Payload.Status == cand.Baseline.Status
		if sim > fpSim && !cand.SimilarOK {
			// Payload indistinguishable from baseline: soft-404 / custom 404
			// served for a missing path, regardless of status code.
			// SimilarOK opts out: for cache deception the identical body IS the signal.
			s.recordKill("soft-404")
			if s.RecallMode {
				// paranoid profile (H-17): recall over precision - surface
				// the candidate as filtered with the honest reason instead
				// of dropping it
				return s.build(cand, core.VerdictFiltered, 0.30, nil, nil,
					"filtered: soft-404 (payload indistinguishable from baseline) - surfaced by recall mode"), false, "", nil
			}
			return nil, true, "soft-404: payload indistinguishable from baseline", nil
		}
	} else {
		pay = norm(cand.Payload.Body)
	}

	// 4. WAF interaction → honest "filtered", never "vulnerable".
	waf := DetectWAF(cand.Payload)
	if waf != nil && waf.Blocked {
		reason := "waf-blocked"
		if !waf.Signature {
			reason = s.disambiguateBlock(cand)
		}
		s.recordKill("waf-blocked")
		return s.build(cand, core.VerdictFiltered, 0.30, waf, nil, ""), false, reason, nil
	}

	// 5. Reproducibility: re-send the payload probe and require it to
	//    reproduce. Non-deterministic servers → inconclusive.
	//    Every re-send is logged for the evidence timeline.
	rounds := s.VerifyRounds
	matched := 0
	var timeline []string
	start := time.Now()
	if cand.Baseline != nil {
		timeline = append(timeline, fmt.Sprintf("[%s] baseline %s -> %d (%d bytes)",
			start.Format("15:04:05.000"), cand.URL, cand.Baseline.Status, len(cand.Baseline.Body)))
	}
	if cand.Payload != nil {
		timeline = append(timeline, fmt.Sprintf("[%s] payload  %s -> %d (%d bytes)",
			time.Now().Format("15:04:05.000"), cand.URL, cand.Payload.Status, len(cand.Payload.Body)))
	}
	if rounds > 0 && cand.Resend != nil {
		for i := 0; i < rounds; i++ {
			resp, err := cand.Resend(ctx)
			if err != nil {
				timeline = append(timeline, fmt.Sprintf("[%s] resend %d/%d -> error: %v",
					time.Now().Format("15:04:05.000"), i+1, rounds, err))
				s.recordKill("repro-unstable")
				return s.build(cand, core.VerdictInconclusive, 0.25, nil, timeline, ""), false, "", nil
			}
			ok := resp.Status == cand.Payload.Status &&
				Similarity(norm(resp.Body), pay) >= reproSimThresh
			if ok {
				matched++
			}
			timeline = append(timeline, fmt.Sprintf("[%s] resend %d/%d -> %d (%d bytes) %s",
				time.Now().Format("15:04:05.000"), i+1, rounds, resp.Status, len(resp.Body),
				map[bool]string{true: "match", false: "MISMATCH"}[ok]))
		}
	}
	reproRatio := 0.0
	if rounds > 0 {
		reproRatio = float64(matched) / float64(rounds)
	}

	// 6. Calibrated confidence: blend module prior with request signals,
	//    weighted per check family (execution-style checks lean on
	//    reproducibility; body diffs on reflection-style checks).
	simDelta := 1 - sim
	statusDelta := 0.0
	if !sameStatus {
		statusDelta = 1
	}
	wSim, wRepro, wStatus := weightsFor(cand.Kind)
	signals := wSim*simDelta + wRepro*reproRatio + wStatus*statusDelta
	prior := cand.Prior
	if prior <= 0 {
		prior = defaultPrior
	}
	confidence := 0.5*signals + 0.5*prior
	if confidence > 1 {
		confidence = 1
	}
	breakdown := fmt.Sprintf("confidence %.2f = 0.5×(body-difference %.2f×%.2f + reproducibility %.2f×%.2f + status-difference %.2f×%.2f) + 0.5×(module prior %.2f); thresholds: vulnerable ≥ %.2f, suspected ≥ %.2f",
		confidence, wSim, simDelta, wRepro, reproRatio, wStatus, statusDelta, prior, verdictVuln, verdictSuspected)

	var verdict core.Verdict
	switch {
	case rounds > 0 && reproRatio < 1:
		verdict = core.VerdictInconclusive // unstable server: never assert
	case confidence >= verdictVuln:
		verdict = core.VerdictVulnerable
	case confidence >= verdictSuspected:
		verdict = core.VerdictSuspected
	default:
		s.recordKill("threshold")
		verdict = core.VerdictInconclusive
	}
	f := s.build(cand, verdict, confidence, waf, timeline, breakdown)
	if baselineRederived {
		f.Tags = append(f.Tags, "baseline-rederived")
		f.Evidence = append(f.Evidence, core.Evidence{
			Kind:    "note",
			Content: "module-supplied baseline disagreed with an independent re-fetch and was replaced (anti-laundering check, v4 A3)",
		})
	}
	return f, false, "", nil
}

// persistSuppressed stores the candidate the pipeline declined. The full
// candidate rides along as JSON so the console can show what WOULD have been
// reported and the operator can un-suppress it. The Resend closure cannot be
// marshaled (encoding/json rejects ANY func field, even nil), so this writes
// an explicit reviewable projection instead.
func (s *Sink) persistSuppressed(cand *core.Candidate, reason string) error {
	b, err := json.Marshal(struct {
		ID, Module, Title, Kind, Asset, URL string
		Description, Remediation            string
		Severity                            string
		Tags                                []string
		Baseline, Payload                   *core.Probe
		Prior                               float64
		Deterministic, SimilarOK            bool
		Observation                         bool
		Reasoning                           []string
	}{
		ID:            cand.ID,
		Module:        cand.Module,
		Title:         cand.Title,
		Kind:          cand.Kind,
		Asset:         cand.Asset,
		URL:           cand.URL,
		Description:   cand.Description,
		Remediation:   cand.Remediation,
		Severity:      string(cand.Severity),
		Tags:          cand.Tags,
		Baseline:      cand.Baseline,
		Payload:       cand.Payload,
		Prior:         cand.Prior,
		Deterministic: cand.Deterministic,
		SimilarOK:     cand.SimilarOK,
		Observation:   cand.Observation,
		Reasoning:     cand.Reasoning,
	})
	if err != nil {
		// never fail the scan on persistence (I1): store the reason at least
		b = []byte(`{"marshal_error":"candidate not serializable"}`)
	}
	return s.Store.AddSuppressed(&storage.SuppressedCandidate{
		ScanID:      s.ScanID,
		Fingerprint: cand.Fingerprint(),
		Module:      cand.Module,
		Kind:        cand.Kind,
		Title:       cand.Title,
		Reason:      reason,
		Candidate:   string(b),
	})
}

// disambiguateBlock explains what a bare 403/429 (no WAF product
// signature) actually means, using the baseline as the reference point.
// Verdict stays filtered either way — a bare 403 is never proof — but the
// REASON is honest about which of the three possibilities it is:
//   - target-wide behavior (baseline also 403): no filter-specific signal
//   - an access-control boundary (baseline 200): the server says forbidden,
//     which is the access control working, not a WAF interacting
//   - unknown (no baseline): cannot tell
func (s *Sink) disambiguateBlock(cand *core.Candidate) string {
	switch {
	case cand.Baseline == nil:
		return "403/429 without WAF signature (no baseline to disambiguate — treating as unproven, not filtered-by-filter)"
	case cand.Baseline.Status == cand.Payload.Status:
		return "target-wide " + fmt.Sprint(cand.Payload.Status) + " (baseline answers the same — no filter-specific signal)"
	case cand.Payload.Status == 403:
		return "403-forbidden on a " + fmt.Sprint(cand.Baseline.Status) + " baseline — access-control response, not a WAF filter"
	default:
		return "429 rate-limit without WAF signature — throttled, not proof either way"
	}
}

// weightsFor returns the signal weights for a check family. Default is
// the diff-based blend; execution-style checks (browser-rendered canaries,
// out-of-band callbacks) lean on reproducibility because their payload
// bodies are synthetic markers, not comparable pages. Unnamed returns:
// named ones would shadow the wRepro package constant inside this body.
func weightsFor(kind string) (float64, float64, float64) {
	// execution-style checks: the effect is acceptance/callback, not a body
	// diff - reproducibility carries the proof (dom-xss canaries, OOB
	// callbacks, auth-bypass acceptance probes)
	if strings.Contains(kind, "dom-xss") || strings.Contains(kind, "oob-") ||
		strings.Contains(kind, "none-accepted") {
		return 0.20, 0.60, 0.20
	}
	return wSimDelta, wRepro, wStatusDelta
}

// suppressReason records why the last candidate was suppressed (for events).

// noiseContext pulls the brain's measured churn for this target: the list
// of values that changed between two identical fetches (masked out of
// comparisons) and the body variance (which slides the thresholds). Empty
// /zero when no profile exists (tests, pre-brain scans).
func (s *Sink) noiseContext(mc *core.ModuleContext) (dynamic []string, variance float64) {
	if mc == nil || mc.Shared == nil {
		return nil, 0
	}
	b := mc.Shared.Brain()
	if b == nil {
		return nil, 0
	}
	return b.Noise.DynamicTokens, b.Noise.BodyVariance
}

func (s *Sink) build(cand *core.Candidate, verdict core.Verdict, confidence float64, waf *WAF, timeline []string, breakdown string) *core.Finding {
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
	if f.CWE == "" {
		f.CWE = fallbackCWE(cand.Kind)
	}

	// Request evidence: honest reconstruction from the probe URL.
	if cand.URL != "" {
		f.Evidence = append(f.Evidence, core.Evidence{
			Kind: "request",
			Content: fmt.Sprintf("GET %s HTTP/1.1\nHost: %s\n(User-Agent, timeouts and rate limits are set by the scan client)",
				cand.URL, hostOf(cand.URL)),
			Metadata: map[string]string{"module": cand.Module, "kind": cand.Kind},
		})
	}

	// Reasoning evidence FIRST: the module's case file (hypothesis →
	// observations → conclusion) so the console's Story tab leads with why.
	for _, r := range cand.Reasoning {
		f.Evidence = append(f.Evidence, core.Evidence{Kind: "reasoning", Content: r})
	}

	// Attack path: the attacker's step-by-step walkthrough derived from
	// this finding's evidence, closing with the defender's priority.
	if steps := AttackScenario(cand); len(steps) > 0 {
		f.Evidence = append(f.Evidence, core.Evidence{Kind: "attack", Content: strings.Join(steps, "\n")})
	}

	// root-cause hint (v4 A5, H-76): the evidence family that proved the
	// issue, as a tag so reports and triage group by WHY, not just WHAT.
	f.Tags = append(f.Tags, "root:"+cand.RootCauseHint())

	// Response evidence: status, notable headers and a body preview.
	if cand.Payload != nil {
		var b strings.Builder
		fmt.Fprintf(&b, "HTTP %d\n", cand.Payload.Status)
		for _, h := range []string{"Content-Type", "Server", "Location"} {
			if v := cand.Payload.Headers.Get(h); v != "" {
				fmt.Fprintf(&b, "%s: %s\n", h, v)
			}
		}
		body := cand.Payload.Body
		if len(body) > 800 {
			body = body[:800] + "\n… (truncated)"
		}
		b.WriteString("\n")
		b.WriteString(body)
		f.Evidence = append(f.Evidence, core.Evidence{Kind: "response", Content: b.String()})
	}

	// Diff evidence: baseline vs payload.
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

	// Timeline evidence: chronological probe log from verification.
	if len(timeline) > 0 {
		f.Evidence = append(f.Evidence, core.Evidence{
			Kind: "timeline", Content: strings.Join(timeline, "\n"),
		})
	}

	// Confidence evidence: the per-signal breakdown behind the verdict.
	if breakdown != "" {
		f.Evidence = append(f.Evidence, core.Evidence{Kind: "confidence", Content: breakdown})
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
	// DNS-only checks (e.g. email security) have no HTTP probe attached:
	// leave an honest note so every finding carries at least one evidence row.
	if len(f.Evidence) == 0 {
		f.Evidence = append(f.Evidence, core.Evidence{
			Kind:    "note",
			Content: "verified via DNS lookup — no HTTP request attached",
		})
	}
	return f
}

// hostOf extracts the host:port from a URL for request evidence.
func hostOf(rawURL string) string {
	u := strings.TrimPrefix(strings.TrimPrefix(rawURL, "https://"), "http://")
	if i := strings.IndexAny(u, "/?#"); i >= 0 {
		u = u[:i]
	}
	return u
}
