// Package knowledge is ZERQON's canonical assessment knowledge graph.
//
// It is deliberately model-independent: models read bounded views of this
// state and propose decisions, while attempts, evidence, coverage, hypotheses
// and findings are recorded here by the chassis. Evidence is immutable and
// claims are derived from it; a planner assertion is never evidence.
package knowledge

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

// StateVersion is bumped only for incompatible snapshot changes.
const StateVersion = 1

type EntityKind string

const (
	EntityAsset      EntityKind = "asset"
	EntityEndpoint   EntityKind = "endpoint"
	EntityIdentity   EntityKind = "identity"
	EntityTechnology EntityKind = "technology"
)

type RelationKind string

const (
	RelExposes      RelationKind = "exposes"
	RelHandledBy    RelationKind = "handled_by"
	RelCanAccess    RelationKind = "can_access"
	RelInstanceOf   RelationKind = "instance_of"
	RelRelatedTo    RelationKind = "related_to"
	RelTestedBy     RelationKind = "tested_by"
	RelProduced     RelationKind = "produced"
	RelSupports     RelationKind = "supports"
	RelContradicts  RelationKind = "contradicts"
	RelAffects      RelationKind = "affects"
	RelDependsOn    RelationKind = "depends_on"
	RelHypothesisOf RelationKind = "hypothesis_of"
)

type EvidenceKind string

const (
	EvidenceHTTP        EvidenceKind = "http_exchange"
	EvidenceTool        EvidenceKind = "tool_output"
	EvidenceDiff        EvidenceKind = "differential"
	EvidenceOOBCallback EvidenceKind = "oob_callback"
	EvidenceImport      EvidenceKind = "imported"
	EvidenceObserved    EvidenceKind = "observation"
)

type HypothesisStatus string

const (
	HypothesisOpen      HypothesisStatus = "open"
	HypothesisSupported HypothesisStatus = "supported"
	HypothesisRefuted   HypothesisStatus = "refuted"
	HypothesisAbandoned HypothesisStatus = "abandoned"
)

type FindingStatus string

const (
	FindingProposed  FindingStatus = "proposed"
	FindingConfirmed FindingStatus = "confirmed"
	FindingRejected  FindingStatus = "rejected"
)

type AttemptState string

const (
	AttemptRunning     AttemptState = "running"
	AttemptCompleted   AttemptState = "completed"
	AttemptInterrupted AttemptState = "interrupted"
	AttemptCancelled   AttemptState = "cancelled"
)

// TestResult is what the test itself returned, independent of whether the
// hypothesis is true. An error or blocked request is inconclusive, never a
// negative result.
type TestResult string

const (
	ResultSignal       TestResult = "signal"
	ResultNoSignal     TestResult = "no_signal"
	ResultInconclusive TestResult = "inconclusive"
)

// FailureClass explains why a test did not complete validly. Empty on a
// valid test.
type FailureClass string

const (
	FailureNone        FailureClass = ""
	FailureEnvironment FailureClass = "environment"
	FailureAuth        FailureClass = "auth"
	FailurePolicy      FailureClass = "policy"
	FailureTool        FailureClass = "tool"
	FailureTarget      FailureClass = "target"
	FailureUnknown     FailureClass = "unknown"
	// FailureProvider is the model/LLM layer failing its side of the
	// call: transport, timeout, rate limit, malformed reply. Distinct
	// from environment (the execution layer) and target (the scanned
	// host): a 429 from the model API is retryable at the provider layer
	// and never a negative security result.
	FailureProvider FailureClass = "provider"

	// The pass ended before its test did. None of these blames the target
	// or the infrastructure.
	FailureInterrupted  FailureClass = "interrupted"   // campaign stopped, restarted or lost the lease
	FailureBudget       FailureClass = "budget"        // out of tokens
	FailureStepCap      FailureClass = "step_cap"      // out of steps or turns
	FailureDeadEnd      FailureClass = "dead_end"      // the loop guard stopped a repeating pass
	FailureKilled       FailureClass = "killed"        // the planner retired it
	FailureInvalidCalls FailureClass = "invalid_calls" // the model could not form a valid tool call
)

type CoverageState string

const (
	CoverageUntested     CoverageState = "untested"
	CoverageInProgress   CoverageState = "in_progress"
	CoverageInconclusive CoverageState = "inconclusive"
	CoverageNoSignal     CoverageState = "tested_no_signal"
	CoverageSignal       CoverageState = "signal_pending_validation"
	CoverageConfirmed    CoverageState = "confirmed"
	CoverageBlocked      CoverageState = "blocked"
	CoverageOutOfScope   CoverageState = "out_of_scope"
)

// Entity is a target thing: asset, endpoint, identity or technology.
type Entity struct {
	ID         string         `json:"id"`
	CompanyID  string         `json:"company_id"`
	CampaignID string         `json:"campaign_id,omitempty"`
	Kind       EntityKind     `json:"kind"`
	Key        string         `json:"key"`
	Name       string         `json:"name,omitempty"`
	Data       map[string]any `json:"data,omitempty"`
	Producer   string         `json:"producer"`
	Evidence   []string       `json:"evidence,omitempty"`
	Seq        int64          `json:"seq"`
	CreatedAt  time.Time      `json:"created_at"`
	UpdatedAt  time.Time      `json:"updated_at"`
}

// Relation is a typed, evidence-linked edge between two entities.
type Relation struct {
	ID          string         `json:"id"`
	CampaignID  string         `json:"campaign_id"`
	From        string         `json:"from"`
	To          string         `json:"to"`
	Kind        RelationKind   `json:"kind"`
	Data        map[string]any `json:"data,omitempty"`
	Producer    string         `json:"producer"`
	EvidenceIDs []string       `json:"evidence_ids,omitempty"`
	Seq         int64          `json:"seq"`
	Status      string         `json:"status"` // active | retracted
	CreatedAt   time.Time      `json:"created_at"`
}

// Evidence is an immutable observation. Producers are tools, sensors, imports
// or the engine; models never create evidence directly.
type Evidence struct {
	ID           string         `json:"id"`
	CompanyID    string         `json:"company_id"`
	CampaignID   string         `json:"campaign_id"`
	AttemptID    string         `json:"attempt_id,omitempty"`
	HypothesisID string         `json:"hypothesis_id,omitempty"`
	FindingIDs   []string       `json:"finding_ids,omitempty"`
	Kind         EvidenceKind   `json:"kind"`
	Source       string         `json:"source"`
	Summary      string         `json:"summary,omitempty"`
	ArtifactRef  string         `json:"artifact_ref,omitempty"`
	ContentHash  string         `json:"content_hash"`
	ObservedAt   time.Time      `json:"observed_at"`
	RecordedAt   time.Time      `json:"recorded_at"`
	RecordedSeq  int64          `json:"recorded_seq"`
	EntityIDs    []string       `json:"entity_ids,omitempty"`
	Attributes   map[string]any `json:"attributes,omitempty"`
	Correlation  string         `json:"correlation,omitempty"`
	Polarity     string         `json:"polarity,omitempty"` // supports | contradicts | neutral
	Trust        string         `json:"trust"`              // sensor | tool | imported
}

type Hypothesis struct {
	ID         string           `json:"id"`
	CampaignID string           `json:"campaign_id"`
	Statement  string           `json:"statement"`
	Status     HypothesisStatus `json:"status"`
	// KillsIf (C5): the refutation criterion declared AT CREATION - what
	// observation would kill this claim. A hypothesis without one is an
	// unfalsifiable backlog entry.
	KillsIf string `json:"kills_if,omitempty"`
	// Host (C5): the surface the claim acts on (the declaring intent's
	// host) - the open-backlog cap keys on it.
	Host          string    `json:"host,omitempty"`
	ResolvedBy    string    `json:"resolved_by,omitempty"` // attempt id
	Supporting    []string  `json:"supporting,omitempty"`  // evidence ids
	Contradicting []string  `json:"contradicting,omitempty"`
	TestedBy      []string  `json:"tested_by,omitempty"`
	Producer      string    `json:"producer"`
	Rationale     string    `json:"rationale,omitempty"`
	Seq           int64     `json:"seq"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

// Finding is a proposed weakness. It becomes confirmed only when evidence of
// every required kind is linked to it.
type Finding struct {
	ID                    string         `json:"id"`
	CampaignID            string         `json:"campaign_id"`
	Fingerprint           string         `json:"fingerprint"`
	Title                 string         `json:"title"`
	Severity              string         `json:"severity"`
	Status                FindingStatus  `json:"status"`
	Description           string         `json:"description,omitempty"`
	RequiredEvidenceKinds []EvidenceKind `json:"required_evidence_kinds"`
	EvidenceIDs           []string       `json:"evidence_ids,omitempty"`
	HypothesisID          string         `json:"hypothesis_id,omitempty"`
	AttemptID             string         `json:"attempt_id,omitempty"`
	EntityIDs             []string       `json:"entity_ids,omitempty"`
	Producer              string         `json:"producer"`
	Seq                   int64          `json:"seq"`
	CreatedAt             time.Time      `json:"created_at"`
	UpdatedAt             time.Time      `json:"updated_at"`
}

// CoverageCell records what was tested, how, and with what valid result.
// A cell is keyed by subject + question + method + authentication context so
// a negative test of one method never covers a different method.
type CoverageCell struct {
	ID            string        `json:"id"`
	CampaignID    string        `json:"campaign_id"`
	SubjectID     string        `json:"subject_id"`
	SubjectName   string        `json:"subject_name,omitempty"`
	Question      string        `json:"question"`
	Method        string        `json:"method"`
	AuthContext   string        `json:"auth_context,omitempty"`
	State         CoverageState `json:"state"`
	LastAttemptID string        `json:"last_attempt_id,omitempty"`
	ValidAttempts int           `json:"valid_attempts"`
	TotalAttempts int           `json:"total_attempts"`
	EvidenceIDs   []string      `json:"evidence_ids,omitempty"`
	LastReason    string        `json:"last_reason,omitempty"`
	// ConfirmedBy is the evidence-store finding that proved this cell, and
	// ConfirmedAttempt the attempt that brought it.
	ConfirmedBy      string    `json:"confirmed_by,omitempty"`
	ConfirmedAttempt string    `json:"confirmed_attempt,omitempty"`
	Seq              int64     `json:"seq"`
	UpdatedAt        time.Time `json:"updated_at"`
}

type Attempt struct {
	ID            string   `json:"id"`
	CampaignID    string   `json:"campaign_id"`
	CompanyID     string   `json:"company_id"`
	GoalID        string   `json:"goal_id,omitempty"`
	Objective     string   `json:"objective"`
	Approach      string   `json:"approach"`
	Surface       string   `json:"surface,omitempty"`
	Question      string   `json:"question,omitempty"`
	Technique     string   `json:"technique,omitempty"`
	PayloadFamily string   `json:"payload_family,omitempty"`
	AuthContext   string   `json:"auth_context,omitempty"`
	TargetIDs     []string `json:"target_ids,omitempty"`
	Technologies  []string `json:"technologies,omitempty"`
	Expected      string   `json:"expected,omitempty"`
	StopCondition string   `json:"stop_condition,omitempty"`
	// EvidenceExpectation (C2 decision contract): the evidence kind the
	// planner promised this attempt would bind on success (http_exchange,
	// tool_output, differential, oob_callback, observation). The lab scores
	// promise-vs-delivery against it.
	EvidenceExpectation string `json:"evidence_expectation,omitempty"`
	ChangedBecause      string `json:"changed_because,omitempty"`
	// EvidenceNew / EvidenceDup (C4 yield): what this attempt committed vs
	// what was a duplicate of already-recorded evidence for the same asset.
	// The eighth fetch of the same 200 OK commits zero NEW evidence - the
	// progress ledger counts novelty, not activity.
	EvidenceNew int `json:"evidence_new,omitempty"`
	EvidenceDup int `json:"evidence_dup,omitempty"`
	// PremiseRefs (Phase 3B) are the structured ids the planner cites as
	// the changed premise behind a repeat attempt: evidence, entity,
	// hypothesis or attempt records. Additive, backward-compatible JSON.
	PremiseRefs  []string     `json:"premise_refs,omitempty"`
	HypothesisID string       `json:"hypothesis_id,omitempty"`
	Mutation     bool         `json:"mutation,omitempty"`
	Host         string       `json:"host,omitempty"`
	State        AttemptState `json:"state"`
	Result       TestResult   `json:"result,omitempty"`
	Failure      FailureClass `json:"failure_class,omitempty"`
	Valid        bool         `json:"valid"`
	Summary      string       `json:"summary,omitempty"`
	CostTokens   int64        `json:"cost_tokens,omitempty"`
	Turns        int          `json:"turns,omitempty"`
	EvidenceIDs  []string     `json:"evidence_ids,omitempty"`
	FindingIDs   []string     `json:"finding_ids,omitempty"`
	Seq          int64        `json:"seq"`
	StartedAt    time.Time    `json:"started_at"`
	FinishedAt   time.Time    `json:"finished_at,omitempty"`
}

// Signature is the canonical approach key used to recognise repeats. It is
// built from structured fields, never from objective prose.
func (a Attempt) Signature() string {
	parts := []string{
		canon(a.Surface), canon(a.Question), canon(a.Technique),
		canon(a.PayloadFamily), canon(a.AuthContext),
	}
	return strings.Join(parts, "|")
}

func canon(s string) string {
	return strings.Join(strings.Fields(strings.ToLower(strings.TrimSpace(s))), " ")
}

type Goal struct {
	ID          string    `json:"id"`
	CampaignID  string    `json:"campaign_id"`
	Title       string    `json:"title"`
	Body        string    `json:"body,omitempty"`
	Status      string    `json:"status"` // open | proved | abandoned
	DependsOn   []string  `json:"depends_on,omitempty"`
	EvidenceIDs []string  `json:"evidence_ids,omitempty"`
	Seq         int64     `json:"seq"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// Change is one entry in the campaign's ordered change feed. The planner
// reads the tail since its last watermark instead of re-reading the graph.
type Change struct {
	Seq        int64     `json:"seq"`
	Kind       string    `json:"kind"` // entity | relation | evidence | hypothesis | finding | coverage | attempt | goal | campaign
	RefID      string    `json:"ref_id"`
	Summary    string    `json:"summary,omitempty"`
	RecordedAt time.Time `json:"recorded_at"`
}

// State is one campaign's complete assessment graph. It is serialized as a
// snapshot; all changes are made under Store.WithCampaign so projections are
// atomic with the observation that caused them.
type State struct {
	Version    int                      `json:"version"`
	CampaignID string                   `json:"campaign_id"`
	CompanyID  string                   `json:"company_id"`
	Target     string                   `json:"target,omitempty"`
	TaskGoal   string                   `json:"task_goal,omitempty"`
	Seq        int64                    `json:"seq"`
	Entities   map[string]*Entity       `json:"entities,omitempty"`
	Relations  map[string]*Relation     `json:"relations,omitempty"`
	Evidence   map[string]*Evidence     `json:"evidence,omitempty"`
	Hypotheses map[string]*Hypothesis   `json:"hypotheses,omitempty"`
	Findings   map[string]*Finding      `json:"findings,omitempty"`
	Coverage   map[string]*CoverageCell `json:"coverage,omitempty"`
	Attempts   map[string]*Attempt      `json:"attempts,omitempty"`
	Goals      map[string]*Goal         `json:"goals,omitempty"`
	Changes    []Change                 `json:"changes,omitempty"`
	CreatedAt  time.Time                `json:"created_at"`
	UpdatedAt  time.Time                `json:"updated_at"`
}

func newState() *State {
	return &State{
		Version: StateVersion, Entities: map[string]*Entity{},
		Relations: map[string]*Relation{}, Evidence: map[string]*Evidence{},
		Hypotheses: map[string]*Hypothesis{}, Findings: map[string]*Finding{},
		Coverage: map[string]*CoverageCell{}, Attempts: map[string]*Attempt{},
		Goals: map[string]*Goal{},
	}
}

func (s *State) ensureMaps() {
	if s.Version == 0 {
		s.Version = StateVersion
	}
	if s.Entities == nil {
		s.Entities = map[string]*Entity{}
	}
	if s.Relations == nil {
		s.Relations = map[string]*Relation{}
	}
	if s.Evidence == nil {
		s.Evidence = map[string]*Evidence{}
	}
	if s.Hypotheses == nil {
		s.Hypotheses = map[string]*Hypothesis{}
	}
	if s.Findings == nil {
		s.Findings = map[string]*Finding{}
	}
	if s.Coverage == nil {
		s.Coverage = map[string]*CoverageCell{}
	}
	if s.Attempts == nil {
		s.Attempts = map[string]*Attempt{}
	}
	if s.Goals == nil {
		s.Goals = map[string]*Goal{}
	}
}

// Clone returns a deep copy, safe to hand to a planner or another goroutine.
func (s *State) Clone() *State {
	if s == nil {
		return nil
	}
	b, _ := json.Marshal(s)
	var out State
	_ = json.Unmarshal(b, &out)
	out.ensureMaps()
	return &out
}

func (s *State) next(now time.Time) int64 {
	s.Seq++
	s.UpdatedAt = now.UTC()
	return s.Seq
}

func (s *State) change(seq int64, kind, refID, summary string, at time.Time) {
	s.Changes = append(s.Changes, Change{Seq: seq, Kind: kind, RefID: refID, Summary: summary, RecordedAt: at.UTC()})
}

// Snapshot is a planner-safe view at one sequence watermark. It contains
// evidence summaries and references, never raw credential material.
type Snapshot struct {
	CampaignID string         `json:"campaign_id"`
	CompanyID  string         `json:"company_id"`
	Target     string         `json:"target,omitempty"`
	TaskGoal   string         `json:"task_goal,omitempty"`
	Seq        int64          `json:"seq"`
	Entities   []Entity       `json:"entities"`
	Relations  []Relation     `json:"relations"`
	Evidence   []Evidence     `json:"evidence"`
	Hypotheses []Hypothesis   `json:"hypotheses"`
	Findings   []Finding      `json:"findings"`
	Coverage   []CoverageCell `json:"coverage"`
	Attempts   []Attempt      `json:"attempts"`
	Goals      []Goal         `json:"goals"`
}

func (s *State) Snapshot() *Snapshot {
	out := &Snapshot{CampaignID: s.CampaignID, CompanyID: s.CompanyID, Target: s.Target,
		TaskGoal: s.TaskGoal, Seq: s.Seq}
	for _, e := range s.Entities {
		out.Entities = append(out.Entities, *e)
	}
	for _, r := range s.Relations {
		out.Relations = append(out.Relations, *r)
	}
	for _, e := range s.Evidence {
		out.Evidence = append(out.Evidence, *e)
	}
	for _, h := range s.Hypotheses {
		out.Hypotheses = append(out.Hypotheses, *h)
	}
	for _, f := range s.Findings {
		out.Findings = append(out.Findings, *f)
	}
	for _, c := range s.Coverage {
		out.Coverage = append(out.Coverage, *c)
	}
	for _, a := range s.Attempts {
		out.Attempts = append(out.Attempts, *a)
	}
	for _, g := range s.Goals {
		out.Goals = append(out.Goals, *g)
	}
	sort.Slice(out.Entities, func(i, j int) bool { return out.Entities[i].ID < out.Entities[j].ID })
	sort.Slice(out.Relations, func(i, j int) bool { return out.Relations[i].ID < out.Relations[j].ID })
	sort.Slice(out.Evidence, func(i, j int) bool { return out.Evidence[i].RecordedSeq < out.Evidence[j].RecordedSeq })
	sort.Slice(out.Hypotheses, func(i, j int) bool { return out.Hypotheses[i].ID < out.Hypotheses[j].ID })
	sort.Slice(out.Findings, func(i, j int) bool { return out.Findings[i].ID < out.Findings[j].ID })
	sort.Slice(out.Coverage, func(i, j int) bool { return out.Coverage[i].ID < out.Coverage[j].ID })
	sort.Slice(out.Attempts, func(i, j int) bool { return out.Attempts[i].Seq < out.Attempts[j].Seq })
	sort.Slice(out.Goals, func(i, j int) bool { return out.Goals[i].Seq < out.Goals[j].Seq })
	return out
}

// SignatureOf computes an approach signature from its structured fields.
func SignatureOf(surface, question, technique, payloadFamily, authContext string) string {
	return Attempt{Surface: surface, Question: question, Technique: technique,
		PayloadFamily: payloadFamily, AuthContext: authContext}.Signature()
}

// --- validation / errors ------------------------------------------------

var (
	ErrNotFound = errors.New("knowledge: not found")
	ErrConflict = errors.New("knowledge: conflict")
	ErrInvalid  = errors.New("knowledge: invalid input")
	ErrScope    = errors.New("knowledge: cross-company access refused")
)

// ErrCellOutOfScope marks a BeginAttempt refused because the intent's coverage
// cell was waived out of scope. It wraps ErrConflict so existing conflict
// checks still match; a caller that can retry a different surface (the strict
// worker loop) keys on it to fail one intent instead of the whole campaign.
var ErrCellOutOfScope = fmt.Errorf("%w: coverage cell out of scope", ErrConflict)

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, args...))
}

// --- identifiers / hashing ----------------------------------------------

func tokenHash(parts ...string) string {
	h := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(h[:16])
}

func newID(prefix string) string {
	// Random ids: time-based ids collide on platforms with coarse clocks when
	// two records are created in the same tick (and identical ids overwrite
	// each other in the graph maps).
	var b [12]byte
	if _, err := rand.Read(b[:]); err == nil {
		return prefix + "_" + hex.EncodeToString(b[:])
	}
	return prefix + "_" + tokenHash(fmt.Sprintf("%s|%d", prefix, time.Now().UnixNano()))[:20]
}

// EntityID is deterministic so repeated observations of the same canonical
// thing resolve to one node. Company scope is part of the key.
func EntityID(companyID string, kind EntityKind, key string) string {
	scope := strings.TrimSpace(companyID)
	if scope == "" {
		scope = "unscoped"
	}
	return "ent_" + tokenHash(scope, string(kind), canon(key))[:20]
}

func coverageID(subject, question, method, auth string) string {
	return "cov_" + tokenHash(canon(subject), canon(question), canon(method), canon(auth))[:20]
}

func findingFingerprint(campaignID, key string) string {
	return "fp_" + tokenHash(campaignID, canon(key))[:20]
}

// redactData drops secret-shaped values from graph attributes. Credentials
// belong in the secret store and are referenced by id, never embedded here.
func redactData(in map[string]any) map[string]any {
	if in == nil {
		return nil
	}
	out := make(map[string]any, len(in))
	for k, v := range in {
		lk := strings.ToLower(k)
		if strings.Contains(lk, "password") || strings.Contains(lk, "passwd") ||
			strings.Contains(lk, "secret") || strings.Contains(lk, "token") ||
			strings.Contains(lk, "cookie") || strings.Contains(lk, "authorization") ||
			strings.Contains(lk, "api_key") || strings.Contains(lk, "apikey") ||
			lk == "session" || lk == "credential" || lk == "credentials" {
			out[k] = "[redacted]"
			continue
		}
		out[k] = redactValue(v)
	}
	return out
}

func redactValue(v any) any {
	switch t := v.(type) {
	case map[string]any:
		return redactData(t)
	case []any:
		out := make([]any, len(t))
		for i := range t {
			out[i] = redactValue(t[i])
		}
		return out
	default:
		return v
	}
}
