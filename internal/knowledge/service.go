package knowledge

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

// Service is the assessment graph's public API. Every mutation runs inside
// one Store.WithCampaign transaction, so evidence, projections, coverage,
// findings and the change feed always advance together.
type Service struct {
	store Store
	now   func() time.Time
}

func New(store Store) *Service {
	if store == nil {
		store = NewMemoryStore()
	}
	return &Service{store: store, now: func() time.Time { return time.Now().UTC() }}
}

func (s *Service) Store() Store { return s.store }

type CampaignInput struct {
	CampaignID string
	CompanyID  string
	Target     string
	TaskGoal   string
}

type EntityInput struct {
	Kind       EntityKind
	Key        string
	Name       string
	Data       map[string]any
	Producer   string
	EvidenceID string
}

type RelationInput struct {
	From        string
	To          string
	Kind        RelationKind
	Data        map[string]any
	Producer    string
	EvidenceIDs []string
}

type GoalInput struct {
	// ID lets callers align a goal with the orchestrator's todolist id. An
	// empty ID gets a fresh one.
	ID          string
	Title       string
	Body        string
	DependsOn   []string
	EvidenceIDs []string
}

type HypothesisInput struct {
	Statement string
	// KillsIf (C5): the declared refutation criterion. Empty = the
	// structural default (a valid completed attempt without the expected
	// signal refutes the claim) still applies.
	KillsIf string
	// Host (C5): the surface the hypothesis acts on, for the open-backlog
	// cap. Empty = uncapped (legacy callers).
	Host      string
	Rationale string
	Producer  string
}

type FindingProposal struct {
	FingerprintKey        string
	Title                 string
	Severity              string
	Description           string
	RequiredEvidenceKinds []EvidenceKind
	HypothesisID          string
	EntityIDs             []string
	Producer              string
}

type EvidenceInput struct {
	AttemptID    string
	HypothesisID string
	FindingIDs   []string
	Kind         EvidenceKind
	Source       string
	Summary      string
	ArtifactRef  string
	ContentHash  string
	ObservedAt   time.Time
	EntityIDs    []string
	Attributes   map[string]any
	Correlation  string
	Polarity     string
}

type BeginAttemptInput struct {
	GoalID        string
	Objective     string
	Approach      string
	Surface       string
	Question      string
	Technique     string
	PayloadFamily string
	AuthContext   string
	TargetIDs     []string
	Technologies  []string
	Expected      string
	StopCondition string
	// EvidenceExpectation (C2): the evidence kind the planner promises this
	// attempt binds on success.
	EvidenceExpectation string
	ChangedBecause      string
	// PremiseRefs (Phase 3B): the record ids the planner cites as the
	// changed premise for a repeat attempt.
	PremiseRefs  []string
	HypothesisID string
	Mutation     bool
	Host         string
}

type FinishAttemptInput struct {
	AttemptID        string
	State            AttemptState // default completed
	Result           TestResult
	Failure          FailureClass
	Valid            bool
	Summary          string
	CostTokens       int64
	Turns            int
	Evidence         []EvidenceInput
	ProposedFindings []FindingProposal
	// Proven lists the findings this attempt reported that the evidence
	// verifier accepted. One that answers the cell's question confirms it.
	Proven []ProvenFinding
}

type WaiveInput struct {
	CellID string
	By     string
	Reason string
}

// --- transaction plumbing ------------------------------------------------

func (s *Service) mutate(ctx context.Context, campaignID string, fn func(*State, time.Time) error) (*State, error) {
	if strings.TrimSpace(campaignID) == "" {
		return nil, invalid("empty campaign id")
	}
	var result *State
	_, err := s.store.WithCampaign(ctx, campaignID, func(raw []byte, exists bool) ([]byte, error) {
		st := newState()
		if exists && len(raw) > 0 {
			if err := json.Unmarshal(raw, st); err != nil {
				return nil, fmt.Errorf("knowledge: decode campaign %s: %w", campaignID, err)
			}
		}
		st.ensureMaps()
		if !exists {
			st.CampaignID = campaignID
			st.CreatedAt = s.now().UTC()
		}
		if st.CampaignID == "" {
			st.CampaignID = campaignID
		}
		if err := fn(st, s.now().UTC()); err != nil {
			return nil, err
		}
		st.UpdatedAt = s.now().UTC()
		b, err := json.Marshal(st)
		if err != nil {
			return nil, err
		}
		result = st
		return b, nil
	})
	// Surface the persistence outcome: WithCampaign sets result inside its
	// callback, but the store still writes AFTER the callback returns, and
	// that write can fail (a foreign-key rejection for a deleted campaign, a
	// serialization error). Returning result without checking err would
	// report a write that never landed.
	if err != nil {
		return nil, err
	}
	if result != nil {
		return result.Clone(), nil
	}
	return nil, err
}

func (s *Service) view(ctx context.Context, campaignID string) (*State, error) {
	raw, exists, err := s.store.LoadCampaign(ctx, campaignID)
	if err != nil {
		return nil, err
	}
	if !exists {
		return nil, ErrNotFound
	}
	st := newState()
	if err := json.Unmarshal(raw, st); err != nil {
		return nil, err
	}
	st.ensureMaps()
	return st, nil
}

// OpenCampaign creates the campaign graph or fills in metadata supplied by
// later callers. It never overwrites an existing company with a different one.
func (s *Service) OpenCampaign(ctx context.Context, in CampaignInput) (*State, error) {
	if strings.TrimSpace(in.CampaignID) == "" {
		return nil, invalid("campaign id required")
	}
	return s.mutate(ctx, in.CampaignID, func(st *State, now time.Time) error {
		if st.CompanyID != "" && in.CompanyID != "" && st.CompanyID != in.CompanyID {
			return fmt.Errorf("%w: campaign belongs to another company", ErrScope)
		}
		changed := false
		if st.CompanyID == "" && in.CompanyID != "" {
			st.CompanyID = in.CompanyID
			changed = true
		}
		if in.Target != "" && st.Target != in.Target {
			st.Target = in.Target
			changed = true
		}
		if in.TaskGoal != "" && st.TaskGoal != in.TaskGoal {
			st.TaskGoal = in.TaskGoal
			changed = true
		}
		if changed {
			seq := st.next(now)
			st.change(seq, "campaign", st.CampaignID, "campaign metadata recorded", now)
		}
		return nil
	})
}

// --- entities, relations, goals, hypotheses, findings --------------------

func (s *Service) AddEntity(ctx context.Context, campaignID string, in EntityInput) (Entity, error) {
	var out Entity
	if strings.TrimSpace(string(in.Kind)) == "" || strings.TrimSpace(in.Key) == "" {
		return out, invalid("entity kind and key required")
	}
	if strings.TrimSpace(in.Producer) == "" {
		in.Producer = "engine"
	}
	_, err := s.mutate(ctx, campaignID, func(st *State, now time.Time) error {
		id := EntityID(st.CompanyID, in.Kind, in.Key)
		seq := st.next(now)
		e, ok := st.Entities[id]
		if !ok {
			e = &Entity{ID: id, CompanyID: st.CompanyID, CampaignID: campaignID,
				Kind: in.Kind, Key: canon(in.Key), Producer: in.Producer, CreatedAt: now}
			st.Entities[id] = e
		}
		// Asset-like entities are shared within a company. An observation by a
		// later campaign updates the entity but appends its evidence rather
		// than replacing provenance.
		if e.Name == "" || in.Name != "" {
			e.Name = in.Name
		}
		if in.Data != nil {
			if e.Data == nil {
				e.Data = map[string]any{}
			}
			for k, v := range redactData(in.Data) {
				e.Data[k] = v
			}
		}
		if in.EvidenceID != "" && !contains(e.Evidence, in.EvidenceID) {
			e.Evidence = append(e.Evidence, in.EvidenceID)
		}
		e.Seq, e.UpdatedAt = seq, now
		st.change(seq, "entity", id, fmt.Sprintf("%s %s observed", in.Kind, in.Name), now)
		out = *e
		return nil
	})
	if err != nil {
		return Entity{}, err
	}
	return out, nil
}

func validRelation(k RelationKind) bool {
	switch k {
	case RelExposes, RelHandledBy, RelCanAccess, RelInstanceOf, RelRelatedTo,
		RelTestedBy, RelProduced, RelSupports, RelContradicts, RelAffects,
		RelDependsOn, RelHypothesisOf:
		return true
	}
	return false
}

func (s *Service) AddRelation(ctx context.Context, campaignID string, in RelationInput) (Relation, error) {
	var out Relation
	if !validRelation(in.Kind) || in.From == "" || in.To == "" {
		return out, invalid("relation requires valid kind, from and to")
	}
	if in.Producer == "" {
		in.Producer = "engine"
	}
	_, err := s.mutate(ctx, campaignID, func(st *State, now time.Time) error {
		if st.Entities[in.From] == nil || st.Entities[in.To] == nil {
			return invalid("relation endpoint does not exist")
		}
		id := "rel_" + tokenHash(campaignID, in.From, in.KindString(), in.To)[:20]
		seq := st.next(now)
		r, ok := st.Relations[id]
		if !ok {
			r = &Relation{ID: id, CampaignID: campaignID, From: in.From, To: in.To,
				Kind: in.Kind, Producer: in.Producer, Status: "active", CreatedAt: now}
			st.Relations[id] = r
		}
		if in.Data != nil {
			if r.Data == nil {
				r.Data = map[string]any{}
			}
			for k, v := range redactData(in.Data) {
				r.Data[k] = v
			}
		}
		for _, ev := range in.EvidenceIDs {
			if st.Evidence[ev] == nil {
				return invalid("relation evidence %s does not exist", ev)
			}
			if !contains(r.EvidenceIDs, ev) {
				r.EvidenceIDs = append(r.EvidenceIDs, ev)
			}
		}
		r.Seq, r.Status = seq, "active"
		st.change(seq, "relation", id, fmt.Sprintf("%s -%s-> %s", in.From, in.Kind, in.To), now)
		out = *r
		return nil
	})
	return out, err
}

// KindString is a tiny helper kept on the value to avoid repeating string
// conversions at call sites that hash relations.
func (r RelationInput) KindString() string { return string(r.Kind) }

func (s *Service) AddGoal(ctx context.Context, campaignID string, in GoalInput) (Goal, error) {
	var out Goal
	if strings.TrimSpace(in.Title) == "" {
		return out, invalid("goal title required")
	}
	_, err := s.mutate(ctx, campaignID, func(st *State, now time.Time) error {
		for _, g := range st.Goals {
			if strings.EqualFold(strings.TrimSpace(g.Title), strings.TrimSpace(in.Title)) {
				out = *g
				return nil
			}
		}
		for _, id := range in.DependsOn {
			if st.Goals[id] == nil {
				return invalid("goal dependency %s does not exist", id)
			}
		}
		seq := st.next(now)
		gid := in.ID
		if gid == "" {
			gid = newID("goal")
		}
		if st.Goals[gid] != nil {
			return fmt.Errorf("%w: goal %s already exists", ErrConflict, gid)
		}
		g := &Goal{ID: gid, CampaignID: campaignID, Title: in.Title,
			Body: in.Body, Status: "open", DependsOn: append([]string(nil), in.DependsOn...),
			EvidenceIDs: append([]string(nil), in.EvidenceIDs...), Seq: seq,
			CreatedAt: now, UpdatedAt: now}
		st.Goals[g.ID] = g
		st.change(seq, "goal", g.ID, "goal added: "+g.Title, now)
		out = *g
		return nil
	})
	return out, err
}

// SetGoalStatus lets the planner abandon a goal or declare it proved. A proof
// needs at least one existing evidence id; model prose alone proves nothing.
func (s *Service) SetGoalStatus(ctx context.Context, campaignID, goalID, status string, evidenceIDs []string) (Goal, error) {
	if status != "open" && status != "proved" && status != "abandoned" {
		return Goal{}, invalid("unknown goal status %q", status)
	}
	var out Goal
	_, err := s.mutate(ctx, campaignID, func(st *State, now time.Time) error {
		g := st.Goals[goalID]
		if g == nil {
			return ErrNotFound
		}
		if status == "proved" && len(evidenceIDs) == 0 {
			return invalid("a goal cannot be proved without evidence ids")
		}
		for _, ev := range evidenceIDs {
			if st.Evidence[ev] == nil {
				return invalid("goal evidence %s does not exist", ev)
			}
			if !contains(g.EvidenceIDs, ev) {
				g.EvidenceIDs = append(g.EvidenceIDs, ev)
			}
		}
		seq := st.next(now)
		g.Status, g.Seq, g.UpdatedAt = status, seq, now
		st.change(seq, "goal", g.ID, "goal "+status, now)
		out = *g
		return nil
	})
	return out, err
}

func (s *Service) OpenHypothesis(ctx context.Context, campaignID string, in HypothesisInput) (Hypothesis, error) {
	if strings.TrimSpace(in.Statement) == "" {
		return Hypothesis{}, invalid("hypothesis statement required")
	}
	if in.Producer == "" {
		in.Producer = "planner"
	}
	// Normalize the declaring surface once so the stored host is consistent
	// case- and whitespace-wise for every caller, not only the strict chassis.
	in.Host = strings.ToLower(strings.TrimSpace(in.Host))
	var out Hypothesis
	_, err := s.mutate(ctx, campaignID, func(st *State, now time.Time) error {
		// Same statement in the same campaign is the same claim.
		for _, h := range st.Hypotheses {
			if strings.EqualFold(strings.TrimSpace(h.Statement), strings.TrimSpace(in.Statement)) {
				// Proposing a retired claim again brings it back: left
				// abandoned, no later result could ever settle it. The fresh
				// Seq restarts its stale window.
				if h.Status == HypothesisAbandoned {
					seq := st.next(now)
					h.Status, h.Seq, h.UpdatedAt = HypothesisOpen, seq, now
					if k := strings.TrimSpace(in.KillsIf); k != "" {
						h.KillsIf = k
					}
					st.change(seq, "hypothesis", h.ID, "hypothesis reopened: "+h.Statement, now)
				}
				out = *h
				return nil
			}
		}
		seq := st.next(now)
		// No per-host cap on open hypotheses: the planner decides how many
		// claims a surface warrants, and the worker team runs as many in
		// parallel as it is sized for. An untested backlog is bounded by the
		// stale sweep (expireStaleHypothesesLocked), not by refusing new
		// claims - a refusal at open time used to fail the claiming worker's
		// whole campaign.
		h := &Hypothesis{ID: newID("hyp"), CampaignID: campaignID, Statement: in.Statement,
			Status: HypothesisOpen, Producer: in.Producer, Rationale: in.Rationale,
			KillsIf: in.KillsIf, Host: strings.ToLower(strings.TrimSpace(in.Host)),
			Seq: seq, CreatedAt: now, UpdatedAt: now}
		st.Hypotheses[h.ID] = h
		st.change(seq, "hypothesis", h.ID, "hypothesis opened: "+h.Statement, now)
		out = *h
		return nil
	})
	return out, err
}

// AbandonHypothesis is a planning decision, not evidence: the claim is set
// aside without being marked false.
func (s *Service) AbandonHypothesis(ctx context.Context, campaignID, hypothesisID, rationale string) (Hypothesis, error) {
	var out Hypothesis
	_, err := s.mutate(ctx, campaignID, func(st *State, now time.Time) error {
		h := st.Hypotheses[hypothesisID]
		if h == nil {
			return ErrNotFound
		}
		seq := st.next(now)
		h.Status, h.Rationale, h.Seq, h.UpdatedAt = HypothesisAbandoned, rationale, seq, now
		st.change(seq, "hypothesis", h.ID, "hypothesis abandoned", now)
		out = *h
		return nil
	})
	return out, err
}

func validateFindingProposal(p FindingProposal) error {
	if strings.TrimSpace(p.Title) == "" && strings.TrimSpace(p.FingerprintKey) == "" {
		return invalid("finding needs a title or fingerprint key")
	}
	if len(p.RequiredEvidenceKinds) == 0 {
		return invalid("finding %q declares no required evidence: model assertion alone cannot confirm a finding", p.Title)
	}
	for _, k := range p.RequiredEvidenceKinds {
		if strings.TrimSpace(string(k)) == "" {
			return invalid("finding has an empty required evidence kind")
		}
	}
	return nil
}

func (s *Service) ProposeFinding(ctx context.Context, campaignID string, p FindingProposal) (Finding, error) {
	if err := validateFindingProposal(p); err != nil {
		return Finding{}, err
	}
	if p.Producer == "" {
		p.Producer = "planner"
	}
	var out Finding
	_, err := s.mutate(ctx, campaignID, func(st *State, now time.Time) error {
		if p.HypothesisID != "" && st.Hypotheses[p.HypothesisID] == nil {
			return invalid("finding hypothesis %s does not exist", p.HypothesisID)
		}
		for _, id := range p.EntityIDs {
			if st.Entities[id] == nil {
				return invalid("finding entity %s does not exist", id)
			}
		}
		key := p.FingerprintKey
		if key == "" {
			key = p.Title
		}
		fp := findingFingerprint(campaignID, key)
		for _, f := range st.Findings {
			if f.Fingerprint == fp {
				out = *f
				return nil
			}
		}
		seq := st.next(now)
		f := &Finding{ID: newID("find"), CampaignID: campaignID, Fingerprint: fp,
			Title: p.Title, Severity: p.Severity, Status: FindingProposed,
			Description: p.Description, RequiredEvidenceKinds: uniqueKinds(p.RequiredEvidenceKinds),
			HypothesisID: p.HypothesisID, EntityIDs: append([]string(nil), p.EntityIDs...),
			Producer: p.Producer, Seq: seq, CreatedAt: now, UpdatedAt: now}
		st.Findings[f.ID] = f
		st.change(seq, "finding", f.ID, "finding proposed: "+f.Title, now)
		out = *f
		return nil
	})
	return out, err
}

func uniqueKinds(in []EvidenceKind) []EvidenceKind {
	seen := map[EvidenceKind]bool{}
	out := make([]EvidenceKind, 0, len(in))
	for _, k := range in {
		if !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	return out
}

// --- evidence ------------------------------------------------------------

func trustedSource(kind EvidenceKind, source string) string {
	l := strings.ToLower(strings.TrimSpace(source))
	if l == "" || strings.HasPrefix(l, "planner") || strings.HasPrefix(l, "model") || l == "llm" {
		return ""
	}
	switch kind {
	case EvidenceOOBCallback:
		return "sensor"
	case EvidenceImport:
		return "imported"
	case EvidenceHTTP, EvidenceTool, EvidenceDiff:
		return "tool"
	default:
		return "observation"
	}
}

func evidenceHash(kind EvidenceKind, source, summary, artifact string) string {
	h := sha256.Sum256([]byte(strings.Join([]string{string(kind), source, summary, artifact}, "\x00")))
	return hex.EncodeToString(h[:])
}

// addEvidenceLocked appends an immutable observation or reuses the existing
// content-addressed record. Associations (attempt, hypothesis, findings,
// entities) are additive; the observation itself is never rewritten.
func (s *Service) addEvidenceLocked(st *State, campaignID string, in EvidenceInput, now time.Time) (*Evidence, bool, error) {
	if strings.TrimSpace(string(in.Kind)) == "" {
		in.Kind = EvidenceObserved
	}
	trust := trustedSource(in.Kind, in.Source)
	if trust == "" {
		return nil, false, invalid("models cannot create evidence (source %q)", in.Source)
	}
	if in.Polarity == "" {
		in.Polarity = "neutral"
	}
	switch in.Polarity {
	case "supports", "contradicts", "neutral":
	default:
		return nil, false, invalid("evidence polarity must be supports, contradicts or neutral")
	}
	if in.ContentHash == "" {
		in.ContentHash = evidenceHash(in.Kind, in.Source, in.Summary, in.ArtifactRef)
	}
	for _, ev := range st.Evidence {
		if ev.CampaignID == campaignID && ev.ContentHash == in.ContentHash && ev.Kind == in.Kind {
			ev = s.linkEvidenceLocked(st, ev, in, now)
			return ev, false, nil
		}
	}
	if in.AttemptID != "" {
		a := st.Attempts[in.AttemptID]
		if a == nil || a.CampaignID != campaignID {
			return nil, false, invalid("evidence attempt %s does not exist", in.AttemptID)
		}
	}
	if in.HypothesisID != "" && st.Hypotheses[in.HypothesisID] == nil {
		return nil, false, invalid("evidence hypothesis %s does not exist", in.HypothesisID)
	}
	if len(in.EntityIDs) > 0 {
		// The model cites the 8-char short entity ids the case file renders;
		// resolve each to its full id (exact-or-prefix) before linking. A new
		// slice is built - the caller's backing array is never mutated.
		resolved := make([]string, 0, len(in.EntityIDs))
		for _, eid := range in.EntityIDs {
			full, rerr := st.resolveEntityID(eid)
			if rerr != nil {
				return nil, false, invalid("evidence entity %s: %v", eid, rerr)
			}
			resolved = append(resolved, full)
		}
		in.EntityIDs = resolved
	}
	seq := st.next(now)
	ev := &Evidence{ID: newID("ev"), CompanyID: st.CompanyID, CampaignID: campaignID,
		AttemptID: in.AttemptID, HypothesisID: in.HypothesisID, Kind: in.Kind,
		Source: in.Source, Summary: in.Summary, ArtifactRef: in.ArtifactRef,
		ContentHash: in.ContentHash, ObservedAt: in.ObservedAt, RecordedAt: now,
		RecordedSeq: seq, EntityIDs: append([]string(nil), in.EntityIDs...),
		Attributes: redactData(in.Attributes), Correlation: in.Correlation,
		Polarity: in.Polarity, Trust: trust}
	if ev.ObservedAt.IsZero() {
		ev.ObservedAt = now
	}
	st.Evidence[ev.ID] = ev
	st.change(seq, "evidence", ev.ID, fmt.Sprintf("%s evidence from %s", ev.Kind, ev.Source), now)
	ev = s.linkEvidenceLocked(st, ev, in, now)
	return ev, true, nil
}

func (s *Service) linkEvidenceLocked(st *State, ev *Evidence, in EvidenceInput, now time.Time) *Evidence {
	changed := false
	if in.AttemptID != "" {
		if a := st.Attempts[in.AttemptID]; a != nil {
			if !contains(a.EvidenceIDs, ev.ID) {
				a.EvidenceIDs = append(a.EvidenceIDs, ev.ID)
				changed = true
			}
			if ev.AttemptID == "" {
				ev.AttemptID = a.ID
			}
		}
	}
	hypID := in.HypothesisID
	if hypID == "" {
		hypID = ev.HypothesisID
	}
	if hypID != "" {
		if h := st.Hypotheses[hypID]; h != nil {
			if ev.HypothesisID == "" {
				ev.HypothesisID = hypID
			}
			switch in.Polarity {
			case "supports":
				if !contains(h.Supporting, ev.ID) {
					h.Supporting = append(h.Supporting, ev.ID)
					changed = true
				}
			case "contradicts":
				if !contains(h.Contradicting, ev.ID) {
					h.Contradicting = append(h.Contradicting, ev.ID)
					changed = true
				}
			}
		}
	}
	for _, fid := range in.FindingIDs {
		if f := st.Findings[fid]; f != nil {
			if !contains(ev.FindingIDs, fid) {
				ev.FindingIDs = append(ev.FindingIDs, fid)
				changed = true
			}
			if !contains(f.EvidenceIDs, ev.ID) {
				f.EvidenceIDs = append(f.EvidenceIDs, ev.ID)
				changed = true
			}
		}
	}
	if changed {
		// The observation itself stays immutable; only its links changed.
		for _, f := range st.Findings {
			s.refreshFindingLocked(st, f, now)
		}
		_, _ = s.settleHypothesesLocked(st, now)
	}
	return ev
}

// RecordEvidence records a standalone observation, including asynchronous
// sensor callbacks. It never schedules planning; the controller decides when
// the next planner turn reads it.
func (s *Service) RecordEvidence(ctx context.Context, campaignID string, in EvidenceInput) (Evidence, bool, error) {
	var out Evidence
	var created bool
	_, err := s.mutate(ctx, campaignID, func(st *State, now time.Time) error {
		ev, isNew, err := s.addEvidenceLocked(st, campaignID, in, now)
		if err != nil {
			return err
		}
		out, created = *ev, isNew
		return nil
	})
	return out, created, err
}

func requiredKindsPresent(required []EvidenceKind, evidence []*Evidence) bool {
	if len(required) == 0 {
		return false
	}
	for _, req := range required {
		ok := false
		for _, ev := range evidence {
			if ev.Kind == req {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	return true
}

func (s *Service) refreshFindingLocked(st *State, f *Finding, now time.Time) {
	if f.Status == FindingRejected {
		return
	}
	var evs []*Evidence
	for _, id := range f.EvidenceIDs {
		if ev := st.Evidence[id]; ev != nil {
			evs = append(evs, ev)
		}
	}
	next := FindingProposed
	if requiredKindsPresent(f.RequiredEvidenceKinds, evs) {
		next = FindingConfirmed
	}
	if next != f.Status {
		seq := st.next(now)
		f.Status, f.Seq, f.UpdatedAt = next, seq, now
		st.change(seq, "finding", f.ID, "finding "+string(next)+": "+f.Title, now)
		if next == FindingConfirmed && f.HypothesisID != "" {
			if h := st.Hypotheses[f.HypothesisID]; h != nil {
				if !contains(h.Supporting, f.ID) {
					h.Supporting = append(h.Supporting, f.ID)
				}
			}
		}
	}
}

// settleHypothesesLocked derives hypothesis status from valid attempts and
// evidence. Invalid/inconclusive tests never refute a claim. An abandoned
// hypothesis stays abandoned.
func (s *Service) settleHypothesesLocked(st *State, now time.Time) (bool, error) {
	changed := false
	for _, h := range st.Hypotheses {
		if h.Status == HypothesisAbandoned {
			continue
		}
		var validSignal, validNegative, validAny bool
		support := false
		for _, a := range st.Attempts {
			if a.HypothesisID != h.ID || !a.Valid || a.State != AttemptCompleted {
				continue
			}
			validAny = true
			if a.Result == ResultNoSignal {
				validNegative = true
			}
			if a.Result == ResultSignal {
				validSignal = true
			}
		}
		for _, f := range st.Findings {
			if f.HypothesisID == h.ID && f.Status == FindingConfirmed {
				support = true
			}
		}
		for _, eid := range h.Supporting {
			ev := st.Evidence[eid]
			if ev == nil {
				continue
			}
			if ev.AttemptID == "" {
				// Direct evidence is not enough on its own unless it comes from
				// a valid attempt; callbacks correlated to an attempt qualify
				// through the attempt checks below.
				continue
			}
			if a := st.Attempts[ev.AttemptID]; a != nil && a.Valid && a.State == AttemptCompleted && a.HypothesisID == h.ID {
				support = true
			}
		}
		next := h.Status
		switch {
		case support:
			next = HypothesisSupported
		case validNegative:
			next = HypothesisRefuted
		case validSignal:
			next = HypothesisOpen
		case !validAny:
			next = HypothesisOpen
		}
		if next != h.Status {
			seq := st.next(now)
			h.Status, h.Seq, h.UpdatedAt = next, seq, now
			st.change(seq, "hypothesis", h.ID, "hypothesis "+string(next)+": "+h.Statement, now)
			changed = true
		}
	}
	return changed, nil
}

// --- attempts and coverage ------------------------------------------------

func coverageSubject(st *State, a *Attempt) (id, name string) {
	if len(a.TargetIDs) > 0 {
		id = a.TargetIDs[0]
		if e := st.Entities[id]; e != nil {
			name = e.Name
			if name == "" {
				name = e.Key
			}
		}
	}
	if id == "" {
		id = "campaign:" + a.CampaignID
		name = st.Target
	}
	return id, name
}

func (s *Service) BeginAttempt(ctx context.Context, campaignID string, in BeginAttemptInput) (Attempt, error) {
	if strings.TrimSpace(in.Objective) == "" || strings.TrimSpace(in.Approach) == "" {
		return Attempt{}, invalid("attempt needs objective and approach")
	}
	var out Attempt
	_, err := s.mutate(ctx, campaignID, func(st *State, now time.Time) error {
		// Parallel workers: several attempts may run at once (the planner
		// splits independent directions and the pool runs them together).
		// The queue's lease already prevents the same intent running twice;
		// the graph records each attempt as its own row.
		if in.GoalID != "" && st.Goals[in.GoalID] == nil {
			return invalid("goal %s does not exist", in.GoalID)
		}
		if in.HypothesisID != "" && st.Hypotheses[in.HypothesisID] == nil {
			return invalid("hypothesis %s does not exist", in.HypothesisID)
		}
		for _, id := range in.TargetIDs {
			if st.Entities[id] == nil {
				return invalid("attempt target %s does not exist", id)
			}
		}
		seq := st.next(now)
		a := &Attempt{ID: newID("att"), CampaignID: campaignID, CompanyID: st.CompanyID,
			GoalID: in.GoalID, Objective: in.Objective, Approach: in.Approach,
			Surface: in.Surface, Question: in.Question, Technique: in.Technique,
			PayloadFamily: in.PayloadFamily, AuthContext: in.AuthContext,
			TargetIDs:    append([]string(nil), in.TargetIDs...),
			Technologies: append([]string(nil), in.Technologies...),
			Expected:     in.Expected, StopCondition: in.StopCondition,
			EvidenceExpectation: in.EvidenceExpectation,
			ChangedBecause:      in.ChangedBecause, HypothesisID: in.HypothesisID,
			PremiseRefs: append([]string(nil), in.PremiseRefs...),
			Mutation:    in.Mutation, Host: in.Host, State: AttemptRunning,
			Seq: seq, StartedAt: now}
		st.Attempts[a.ID] = a
		subj, name := coverageSubject(st, a)
		cid := coverageID(subj, a.Question, a.Technique, a.AuthContext)
		c := st.Coverage[cid]
		if c != nil && c.State == CoverageOutOfScope {
			return fmt.Errorf("%w: %s", ErrCellOutOfScope, c.Question)
		}
		if c == nil {
			c = &CoverageCell{ID: cid, CampaignID: campaignID, SubjectID: subj,
				SubjectName: name, Question: a.Question, Method: a.Technique,
				AuthContext: a.AuthContext, State: CoverageUntested}
			st.Coverage[cid] = c
		}
		c.State, c.LastAttemptID, c.TotalAttempts = CoverageInProgress, a.ID, c.TotalAttempts+1
		c.LastReason, c.Seq, c.UpdatedAt = "attempt started", seq, now
		st.change(seq, "attempt", a.ID, "attempt started: "+a.Objective+" ["+a.Signature()+"]", now)
		st.change(seq, "coverage", c.ID, "testing "+c.Question+" via "+c.Method, now)
		out = *a
		return nil
	})
	return out, err
}

func (s *Service) FinishAttempt(ctx context.Context, campaignID string, in FinishAttemptInput) (Attempt, error) {
	if in.State == "" {
		in.State = AttemptCompleted
	}
	if in.State != AttemptCompleted && in.State != AttemptCancelled && in.State != AttemptInterrupted {
		return Attempt{}, invalid("invalid terminal attempt state %q", in.State)
	}
	var out Attempt
	_, err := s.mutate(ctx, campaignID, func(st *State, now time.Time) error {
		a := st.Attempts[in.AttemptID]
		if a == nil || a.CampaignID != campaignID {
			return ErrNotFound
		}
		if a.State != AttemptRunning {
			return fmt.Errorf("%w: attempt %s already %s", ErrConflict, a.ID, a.State)
		}
		valid := in.Valid
		if in.Result == ResultInconclusive || in.Result == "" {
			valid = false
		}
		if in.Result == "" {
			in.Result = ResultInconclusive
		}
		if !valid && in.Failure == "" {
			in.Failure = FailureUnknown
		}
		if valid && in.Failure != "" {
			return invalid("a valid test cannot carry a failure class")
		}
		if in.State != AttemptCompleted {
			valid = false
			if in.Failure == "" {
				in.Failure = FailureUnknown
			}
		}
		seq := st.next(now)
		a.State, a.Result, a.Failure, a.Valid = in.State, in.Result, in.Failure, valid
		a.Summary, a.CostTokens, a.Turns = in.Summary, in.CostTokens, in.Turns
		a.FinishedAt, a.Seq = now, seq

		// Evidence lands before findings so their policy checks see it.
		// The novelty split is the yield ledger's raw material: a duplicate
		// (same content hash + kind for this campaign) is recorded as a
		// LINK, never as progress.
		for _, evIn := range in.Evidence {
			if evIn.AttemptID == "" {
				evIn.AttemptID = a.ID
			}
			if evIn.HypothesisID == "" {
				evIn.HypothesisID = a.HypothesisID
			}
			if _, fresh, err := s.addEvidenceLocked(st, campaignID, evIn, now); err != nil {
				return err
			} else if fresh {
				a.EvidenceNew++
			} else {
				a.EvidenceDup++
			}
		}
		for _, p := range in.ProposedFindings {
			if err := validateFindingProposal(p); err != nil {
				return err
			}
			if p.HypothesisID == "" {
				p.HypothesisID = a.HypothesisID
			}
			if p.Producer == "" {
				p.Producer = "worker"
			}
			key := p.FingerprintKey
			if key == "" {
				key = p.Title
			}
			fp := findingFingerprint(campaignID, key)
			var f *Finding
			for _, existing := range st.Findings {
				if existing.Fingerprint == fp {
					f = existing
					break
				}
			}
			if f == nil {
				fseq := st.next(now)
				f = &Finding{ID: newID("find"), CampaignID: campaignID, Fingerprint: fp,
					Title: p.Title, Severity: p.Severity, Status: FindingProposed,
					Description:           p.Description,
					RequiredEvidenceKinds: uniqueKinds(p.RequiredEvidenceKinds),
					HypothesisID:          p.HypothesisID, AttemptID: a.ID,
					EntityIDs: append([]string(nil), p.EntityIDs...), Producer: p.Producer,
					Seq: fseq, CreatedAt: now, UpdatedAt: now}
				st.Findings[f.ID] = f
				st.change(fseq, "finding", f.ID, "finding proposed: "+f.Title, now)
			}
			if !contains(a.FindingIDs, f.ID) {
				a.FindingIDs = append(a.FindingIDs, f.ID)
			}
			// All evidence produced by this attempt is available to the
			// finding policy; the policy still requires the declared kinds.
			for _, eid := range a.EvidenceIDs {
				if !contains(f.EvidenceIDs, eid) {
					f.EvidenceIDs = append(f.EvidenceIDs, eid)
				}
				if ev := st.Evidence[eid]; ev != nil && !contains(ev.FindingIDs, f.ID) {
					ev.FindingIDs = append(ev.FindingIDs, f.ID)
				}
			}
			s.refreshFindingLocked(st, f, now)
		}

		// Coverage is derived from the committed attempt and its findings.
		subj, name := coverageSubject(st, a)
		cid := coverageID(subj, a.Question, a.Technique, a.AuthContext)
		c := st.Coverage[cid]
		if c == nil {
			c = &CoverageCell{ID: cid, CampaignID: campaignID, SubjectID: subj,
				SubjectName: name, Question: a.Question, Method: a.Technique,
				AuthContext: a.AuthContext}
			st.Coverage[cid] = c
		}
		authzCap, kept := false, false
		if c.State != CoverageOutOfScope {
			switch {
			case !valid:
				if in.Failure == FailureAuth || in.Failure == FailurePolicy {
					c.State = CoverageBlocked
				} else {
					c.State = CoverageInconclusive
				}
			case a.Result == ResultNoSignal:
				c.State = CoverageNoSignal
				c.ValidAttempts++
			case a.Result == ResultSignal:
				c.ValidAttempts++
				confirmed := false
				for _, fid := range a.FindingIDs {
					if f := st.Findings[fid]; f != nil && f.Status == FindingConfirmed {
						confirmed = true
						break
					}
				}
				// C5: an authz-class cell confirms only through an
				// auth-matrix attempt - "the page returned 200" is not an
				// authorization test, and self-declared coverage stays
				// negotiable unless the method matches the claim. The cap
				// reason is applied after the summary assignment below.
				provenBy, class := "", ""
				for _, p := range in.Proven {
					if class = p.answers(a.Question); p.ID != "" && class != "" {
						confirmed, provenBy = true, p.ID
						break
					}
				}
				// "Is /.env readable without authentication?" mentions auth
				// but its proof is the file, not an authorization test.
				authzCap = confirmed && AuthzQuestion(a.Question) && !AuthzMethod(a.Technique) &&
					(provenBy == "" || class == classAccessControl)
				if authzCap {
					confirmed = false
				}
				if confirmed {
					c.State = CoverageConfirmed
					if provenBy != "" {
						c.ConfirmedBy, c.ConfirmedAttempt = provenBy, a.ID
					}
				} else {
					c.State = CoverageSignal
				}
			default:
				c.State = CoverageInconclusive
			}
			c.LastAttemptID = a.ID
			c.LastReason = a.Summary
			// Proof outlives a retry that proved nothing: only a valid
			// negative test takes a confirmation back.
			switch {
			case c.State == CoverageNoSignal:
				c.ConfirmedBy, c.ConfirmedAttempt = "", ""
			case c.ConfirmedBy != "" && c.State != CoverageConfirmed:
				kept = true
				c.State, c.LastAttemptID = CoverageConfirmed, c.ConfirmedAttempt
				c.LastReason = "confirmed earlier; the latest attempt did not change that"
			}
			if c.LastReason == "" && a.Failure != "" {
				c.LastReason = string(a.Failure)
			}
			if authzCap && !kept {
				c.LastReason = strings.TrimSpace(c.LastReason +
					" — authz cell needs an auth_matrix attempt to confirm")
			}
			// Bind the attempt's evidence to the coverage cell so a covered
			// cell is backed by real evidence records (the divergence audit
			// checks c.EvidenceIDs).
			for _, eid := range a.EvidenceIDs {
				if !contains(c.EvidenceIDs, eid) {
					c.EvidenceIDs = append(c.EvidenceIDs, eid)
				}
			}
			c.Seq, c.UpdatedAt = st.next(now), now
			st.change(c.Seq, "coverage", c.ID, c.Question+" -> "+string(c.State), now)
		}
		_, _ = s.settleHypothesesLocked(st, now)
		s.expireStaleHypothesesLocked(st, now)
		st.change(seq, "attempt", a.ID, "attempt "+string(a.State)+" ("+string(a.Result)+")", now)
		out = *a
		return nil
	})
	return out, err
}

func (s *Service) InterruptAttempt(ctx context.Context, campaignID, attemptID, reason string) (Attempt, error) {
	return s.FinishAttempt(ctx, campaignID, FinishAttemptInput{
		AttemptID: attemptID, State: AttemptInterrupted, Result: ResultInconclusive,
		Failure: FailureInterrupted, Valid: false, Summary: reason,
	})
}

func (s *Service) WaiveCoverage(ctx context.Context, campaignID string, in WaiveInput) (CoverageCell, error) {
	if strings.TrimSpace(in.By) == "" || strings.TrimSpace(in.Reason) == "" {
		return CoverageCell{}, invalid("waive needs an actor and reason")
	}
	var out CoverageCell
	_, err := s.mutate(ctx, campaignID, func(st *State, now time.Time) error {
		c := st.Coverage[in.CellID]
		if c == nil {
			return ErrNotFound
		}
		// C5: a waiver reason the model copied verbatim from another
		// waiver is not a reason - each cell waives on its own grounds.
		if dupID, dup := waiveReasonDuplicates(st, in.Reason); dup && dupID != c.ID {
			return invalid("waive reason duplicates cell %s's waiver - give a cell-specific reason", dupID)
		}
		seq := st.next(now)
		c.State, c.LastReason, c.Seq, c.UpdatedAt = CoverageOutOfScope, "waived by "+in.By+": "+in.Reason, seq, now
		st.change(seq, "coverage", c.ID, "waived: "+in.Reason, now)
		out = *c
		return nil
	})
	return out, err
}

// --- queries --------------------------------------------------------------

func (s *Service) Snapshot(ctx context.Context, campaignID string) (*Snapshot, error) {
	st, err := s.view(ctx, campaignID)
	if err != nil {
		return nil, err
	}
	return st.Snapshot(), nil
}

func (s *Service) State(ctx context.Context, campaignID string) (*State, error) {
	st, err := s.view(ctx, campaignID)
	if err != nil {
		return nil, err
	}
	return st.Clone(), nil
}

// Diff returns the ordered changes after the planner's watermark.
func (s *Service) Diff(ctx context.Context, campaignID string, sinceSeq int64) ([]Change, int64, error) {
	st, err := s.view(ctx, campaignID)
	if err != nil {
		return nil, 0, err
	}
	var out []Change
	for _, c := range st.Changes {
		if c.Seq > sinceSeq {
			out = append(out, c)
		}
	}
	return out, st.Seq, nil
}

// Gaps is the coverage/inconclusive/open-question view the planner reads:
// cells that are untested, in progress, inconclusive, blocked or awaiting
// validation, plus open hypotheses. A clean negative or confirmed finding is
// not a gap.
type Gaps struct {
	Coverage         []CoverageCell `json:"coverage"`
	OpenHypotheses   []Hypothesis   `json:"open_hypotheses"`
	AwaitingEvidence []CoverageCell `json:"awaiting_evidence"`
}

func (s *Service) Gaps(ctx context.Context, campaignID string) (*Gaps, error) {
	st, err := s.view(ctx, campaignID)
	if err != nil {
		return nil, err
	}
	g := &Gaps{}
	for _, c := range st.Coverage {
		switch c.State {
		case CoverageNoSignal, CoverageConfirmed, CoverageOutOfScope:
			continue
		case CoverageSignal:
			g.AwaitingEvidence = append(g.AwaitingEvidence, *c)
		default:
			g.Coverage = append(g.Coverage, *c)
		}
	}
	for _, h := range st.Hypotheses {
		if h.Status == HypothesisOpen {
			g.OpenHypotheses = append(g.OpenHypotheses, *h)
		}
	}
	sort.Slice(g.Coverage, func(i, j int) bool { return g.Coverage[i].ID < g.Coverage[j].ID })
	sort.Slice(g.AwaitingEvidence, func(i, j int) bool { return g.AwaitingEvidence[i].ID < g.AwaitingEvidence[j].ID })
	sort.Slice(g.OpenHypotheses, func(i, j int) bool { return g.OpenHypotheses[i].ID < g.OpenHypotheses[j].ID })
	return g, nil
}

func (s *Service) EvidenceForHypothesis(ctx context.Context, campaignID, hypothesisID string) ([]Evidence, error) {
	st, err := s.view(ctx, campaignID)
	if err != nil {
		return nil, err
	}
	h := st.Hypotheses[hypothesisID]
	if h == nil {
		return nil, ErrNotFound
	}
	var out []Evidence
	seen := map[string]bool{}
	for _, ids := range [][]string{h.Supporting, h.Contradicting} {
		for _, id := range ids {
			if ev := st.Evidence[id]; ev != nil && !seen[id] {
				seen[id] = true
				out = append(out, *ev)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].RecordedSeq < out[j].RecordedSeq })
	return out, nil
}

func (s *Service) EvidenceForFinding(ctx context.Context, campaignID, findingID string) ([]Evidence, error) {
	st, err := s.view(ctx, campaignID)
	if err != nil {
		return nil, err
	}
	f := st.Findings[findingID]
	if f == nil {
		return nil, ErrNotFound
	}
	var out []Evidence
	for _, id := range f.EvidenceIDs {
		if ev := st.Evidence[id]; ev != nil {
			out = append(out, *ev)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].RecordedSeq < out[j].RecordedSeq })
	return out, nil
}

// --- campaign history -----------------------------------------------------

type HistoryFilter struct {
	CompanyID         string
	ExcludeCampaignID string
	Surface           string
	Question          string
	Technique         string
	PayloadFamily     string
	AuthContext       string
	Technology        string
	Limit             int
}

type HistoryEntry struct {
	CampaignID    string       `json:"campaign_id"`
	Target        string       `json:"target,omitempty"`
	AttemptID     string       `json:"attempt_id"`
	Objective     string       `json:"objective"`
	Approach      string       `json:"approach,omitempty"`
	Surface       string       `json:"surface,omitempty"`
	Question      string       `json:"question,omitempty"`
	Technique     string       `json:"technique,omitempty"`
	PayloadFamily string       `json:"payload_family,omitempty"`
	AuthContext   string       `json:"auth_context,omitempty"`
	Signature     string       `json:"signature"`
	Valid         bool         `json:"valid"`
	Result        TestResult   `json:"result,omitempty"`
	Failure       FailureClass `json:"failure_class,omitempty"`
	Summary       string       `json:"summary,omitempty"`
	EvidenceIDs   []string     `json:"evidence_ids,omitempty"`
	CostTokens    int64        `json:"cost_tokens,omitempty"`
	Turns         int          `json:"turns,omitempty"`
	FinishedAt    time.Time    `json:"finished_at,omitempty"`
}

// History returns terminal attempts from campaigns in the caller's company.
// An empty company is refused: cross-company history must never be queried by
// accident. A previous campaign's attempts are decision context, never facts
// about the current target.
func (s *Service) History(ctx context.Context, f HistoryFilter) ([]HistoryEntry, error) {
	if strings.TrimSpace(f.CompanyID) == "" {
		return nil, invalid("history requires a company scope")
	}
	raws, err := s.store.CampaignStates(ctx, f.CompanyID)
	if err != nil {
		return nil, err
	}
	var out []HistoryEntry
	for _, raw := range raws {
		var st State
		if err := json.Unmarshal(raw, &st); err != nil {
			continue
		}
		if st.CompanyID != f.CompanyID || st.CampaignID == f.ExcludeCampaignID {
			continue
		}
		for _, a := range st.Attempts {
			if a.State == AttemptRunning {
				continue
			}
			if !historyMatch(a, f) {
				continue
			}
			out = append(out, HistoryEntry{CampaignID: st.CampaignID, Target: st.Target,
				AttemptID: a.ID, Objective: a.Objective, Approach: a.Approach,
				Surface: a.Surface, Question: a.Question, Technique: a.Technique,
				PayloadFamily: a.PayloadFamily, AuthContext: a.AuthContext,
				Signature: a.Signature(), Valid: a.Valid, Result: a.Result,
				Failure: a.Failure, Summary: a.Summary, EvidenceIDs: a.EvidenceIDs,
				CostTokens: a.CostTokens, Turns: a.Turns, FinishedAt: a.FinishedAt})
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if !out[i].FinishedAt.Equal(out[j].FinishedAt) {
			return out[i].FinishedAt.After(out[j].FinishedAt)
		}
		return out[i].AttemptID < out[j].AttemptID
	})
	limit := f.Limit
	if limit <= 0 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func historyMatch(a *Attempt, f HistoryFilter) bool {
	match := func(want, got string) bool {
		return want == "" || canon(want) == canon(got)
	}
	if !match(f.Surface, a.Surface) || !match(f.Question, a.Question) ||
		!match(f.Technique, a.Technique) || !match(f.PayloadFamily, a.PayloadFamily) ||
		!match(f.AuthContext, a.AuthContext) {
		return false
	}
	if f.Technology != "" {
		ok := false
		for _, t := range a.Technologies {
			if canon(t) == canon(f.Technology) {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	return true
}

// AttemptsBySignature returns terminal attempts in this campaign that used the
// same structured approach. The controller compares the latest sequence with
// the observation watermark to decide whether a repeat has a changed premise.
func (s *Service) AttemptsBySignature(ctx context.Context, campaignID, signature string) ([]Attempt, error) {
	st, err := s.view(ctx, campaignID)
	if err != nil {
		return nil, err
	}
	var out []Attempt
	for _, a := range st.Attempts {
		if a.State == AttemptRunning || a.Signature() != canon(signature) {
			continue
		}
		out = append(out, *a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Seq < out[j].Seq })
	return out, nil
}

func contains(xs []string, want string) bool {
	for _, x := range xs {
		if x == want {
			return true
		}
	}
	return false
}

var _ = errors.Is

// --- C5 integrity helpers ---------------------------------------------------

// authzQuestion reports whether a coverage question is authorization-class.
func AuthzQuestion(q string) bool {
	q = strings.ToLower(q)
	for _, kw := range []string{"auth", "authoriz", "privilege", "access control", "idor", "unauthorized"} {
		if strings.Contains(q, kw) {
			return true
		}
	}
	return false
}

// authzMethod reports whether the attempt's technique is a real
// authorization test (an auth-matrix run), not a plain GET.
func AuthzMethod(technique string) bool {
	t := strings.ToLower(strings.TrimSpace(technique))
	return strings.Contains(t, "auth_matrix") || strings.Contains(t, "auth-matrix") ||
		strings.Contains(t, "auth matrix") || strings.Contains(t, "authmatrix")
}

// expireStaleHypothesesLocked (C5): an open hypothesis with no test activity
// in the last staleHypothesisWindow COMPLETED attempts is ABANDONED as stale,
// instead of permanently occupying the pinned-evidence budget. Sweeps run
// inside mutate().
//
// The clock is COMPLETED attempts only, counted - never the global Seq.
// st.next() bumps Seq on every entity/evidence/coverage/finding/attempt
// change, so raw Seq would age a hypothesis after far fewer than the window of
// real attempts (often 1-3) in a busy campaign. A RUNNING attempt must never
// age anything: it may be testing the very hypothesis, and FinishAttempt
// rewrites its Seq at finish, so mid-flight its Seq is only its start. A
// hypothesis with a live attempt is therefore always kept, and abandoning is
// deterministic (victims sorted by id).
func (s *Service) expireStaleHypothesesLocked(st *State, now time.Time) {
	clock := make([]int64, 0, len(st.Attempts)) // completed attempts: the ticks
	running := map[string]bool{}                // hypotheses with a live attempt
	lastActivity := map[string]int64{}          // hyp id -> newest attempt Seq, any state
	for _, a := range st.Attempts {
		if a.State == AttemptCompleted {
			clock = append(clock, a.Seq)
		}
		if a.HypothesisID != "" {
			if a.State == AttemptRunning {
				running[a.HypothesisID] = true
			}
			if a.Seq > lastActivity[a.HypothesisID] {
				lastActivity[a.HypothesisID] = a.Seq
			}
		}
	}
	if len(clock) < staleHypothesisWindow {
		return // too few completed attempts for anything to be window-stale yet
	}
	sort.Slice(clock, func(i, j int) bool { return clock[i] < clock[j] })
	// completedAfter reports how many completed attempts finished strictly
	// after Seq s.
	completedAfter := func(s int64) int {
		i := sort.Search(len(clock), func(i int) bool { return clock[i] > s })
		return len(clock) - i
	}
	victims := make([]*Hypothesis, 0)
	for _, h := range st.Hypotheses {
		if h.Status != HypothesisOpen || running[h.ID] {
			continue // only open claims age, and never one under active test
		}
		// last test activity, or the opening if never touched
		last := h.Seq
		if la := lastActivity[h.ID]; la > last {
			last = la
		}
		if completedAfter(last) >= staleHypothesisWindow {
			victims = append(victims, h)
		}
	}
	sort.Slice(victims, func(i, j int) bool { return victims[i].ID < victims[j].ID })
	for _, h := range victims {
		seq := st.next(now)
		h.Status, h.Seq, h.UpdatedAt = HypothesisAbandoned, seq, now
		st.change(seq, "hypothesis", h.ID,
			fmt.Sprintf("hypothesis abandoned (stale: no test activity in the last %d completed attempts): %s", staleHypothesisWindow, h.Statement), now)
	}
}

// staleHypothesisWindow: a hypothesis untested for this many attempts is
// stale.
const staleHypothesisWindow = 12

// waiveReasonTokens tokenizes a waiver reason for near-duplicate checks.
func waiveReasonTokens(s string) map[string]bool {
	out := map[string]bool{}
	cur := strings.Builder{}
	for _, r := range strings.ToLower(s) {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			cur.WriteRune(r)
			continue
		}
		if cur.Len() >= 4 {
			out[cur.String()] = true
		}
		cur.Reset()
	}
	if cur.Len() >= 4 {
		out[cur.String()] = true
	}
	return out
}

// WaiveReasonIsVacuous reports a reason with no word long enough to compare.
func WaiveReasonIsVacuous(reason string) bool { return len(waiveReasonTokens(reason)) == 0 }

// WaiveReasonsOverlap reports whether two waiver reasons are near-copies:
// containment >= 0.8 over 4+ char tokens.
func WaiveReasonsOverlap(a, b string) bool {
	ta, tb := waiveReasonTokens(a), waiveReasonTokens(b)
	smaller := min(len(ta), len(tb))
	if smaller == 0 {
		return false
	}
	inter := 0
	for t := range ta {
		if tb[t] {
			inter++
		}
	}
	return float64(inter)/float64(smaller) >= 0.8
}

// waiveReasonDuplicates reports whether a reason is a near-copy of another
// waived cell's reason (containment >= 0.8 over 4+ char tokens): a model
// copying one waiver's justification across cells is not a reason.
func waiveReasonDuplicates(st *State, reason string) (string, bool) {
	for _, c := range st.Coverage {
		if c.State == CoverageOutOfScope && c.LastReason != "" && WaiveReasonsOverlap(reason, c.LastReason) {
			return c.ID, true
		}
	}
	return "", false
}
