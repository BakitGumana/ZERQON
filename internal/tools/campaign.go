package tools

// The campaign graph tools (graph-as-tools): the pass writes and reads the
// canonical assessment graph itself instead of reporting through sinks only.
// ARTEX-style worker autonomy, ZERQON-style integrity: every fact the model
// records carries observation trust (never sensor trust), every write is
// attributed to the worker, and the chassis validates every reference -
// relations must cite existing endpoints, coverage of judgment stays out.
//
// Risk note: the risk axis grades TARGET impact (network/write/destructive).
// These tools touch the campaign's own knowledge graph - bookkeeping, not
// the target - so they stay RiskRead and work in read-only (recon) passes.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"

	"github.com/BakitGumana/zerqon/internal/knowledge"
)

// knowledgeService is what the campaign graph tools write through. Nil
// (tool not wired by the runtime) = the tool refuses with a clear error,
// never a silent no-op.
var _ = knowledge.EntityAsset // keep the import honest when editing

// factTool is record_fact: the worker records an immutable observation it
// made during the pass. Trust lands as "observation" - attributed to the
// worker, distinct from sensor evidence - and the entry is deduped by
// content hash, so re-recording the same fact is a no-op.
type factTool struct{ kg *knowledge.Service }

func (t *factTool) SetKnowledge(kg *knowledge.Service) { t.kg = kg }

func (t *factTool) Name() string { return "record_fact" }
func (t *factTool) Risk() Risk   { return RiskRead }
func (t *factTool) Summary() string {
	return "Record an observation you made this pass into the campaign's knowledge graph (deduped; observation trust). Cite the tool that produced it."
}
func (t *factTool) Describe() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "properties": {
    "summary":      {"type": "string", "description": "the observation, one factual sentence (8-600 chars): what you saw, where, and what it means"},
    "observed_with": {"type": "string", "description": "the tool that produced the observation (http, browser, files, ...) - attribution"},
    "artifact_ref": {"type": "string", "description": "optional reference to the raw artifact (task-dir file, traffic id)"},
    "entity_ids":   {"type": "array", "items": {"type": "string"}, "description": "optional: entity ids this fact is about (max 8)"}
  },
  "required": ["summary"]
}`)
}

func (t *factTool) Run(ctx context.Context, env *Env, raw json.RawMessage) (*Result, error) {
	if t.kg == nil {
		return nil, fmt.Errorf("record_fact: not wired to a campaign knowledge graph")
	}
	var a struct {
		Summary      string   `json:"summary"`
		ObservedWith string   `json:"observed_with"`
		ArtifactRef  string   `json:"artifact_ref"`
		EntityIDs    []string `json:"entity_ids"`
	}
	if err := json.Unmarshal(raw, &a); err != nil {
		return nil, fmt.Errorf("record_fact: %w", err)
	}
	summary := strings.TrimSpace(a.Summary)
	if len(summary) < 8 || len(summary) > 600 {
		return nil, fmt.Errorf("record_fact: summary must be 8-600 chars of one factual observation (got %d)", len(summary))
	}
	if len(a.EntityIDs) > 8 {
		return nil, fmt.Errorf("record_fact: at most 8 entity_ids")
	}
	ev, created, err := t.kg.RecordEvidence(ctx, env.TaskID, knowledge.EvidenceInput{
		Kind:        knowledge.EvidenceObserved,
		Source:      "worker",
		Summary:     summary,
		ArtifactRef: strings.TrimSpace(a.ArtifactRef),
		EntityIDs:   a.EntityIDs,
		Attributes:  map[string]any{"observed_with": strings.TrimSpace(a.ObservedWith), "intent_id": env.IntentID},
	})
	if err != nil {
		return nil, fmt.Errorf("record_fact: %w", err)
	}
	if !created {
		return &Result{Summary: fmt.Sprintf("fact already recorded (%s)", ev.ID), Output: []byte(ev.ID)}, nil
	}
	return &Result{Summary: "fact recorded " + ev.ID, Output: []byte(ev.ID)}, nil
}

// insertAssetsTool is insert_assets: the worker claims what it discovered.
// The chassis canonicalizes (kind validation + dedup), the model proposes.
type insertAssetsTool struct{ kg *knowledge.Service }

func (t *insertAssetsTool) SetKnowledge(kg *knowledge.Service) { t.kg = kg }

func (t *insertAssetsTool) Name() string { return "insert_assets" }
func (t *insertAssetsTool) Risk() Risk   { return RiskRead }
func (t *insertAssetsTool) Summary() string {
	return "Record discovered assets/endpoints/technologies/identities into the campaign graph (deduped by the chassis; max 25 per call)."
}
func (t *insertAssetsTool) Describe() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "properties": {
    "assets": {
      "type": "array",
      "items": {
        "type": "object",
        "properties": {
          "kind": {"type": "string", "enum": ["asset", "endpoint", "technology", "identity"], "description": "asset = a host/url; endpoint = a route on a known asset; technology = a stack fingerprint; identity = an account/principal"},
          "key":  {"type": "string", "description": "canonical value: the url/host for assets, the path for endpoints, name+version for technologies"},
          "name": {"type": "string", "description": "optional display name (defaults to key)"}
        },
        "required": ["kind", "key"]
      },
      "description": "1-25 entries discovered this pass"
    }
  },
  "required": ["assets"]
}`)
}

// canonicalAssetKey validates one claimed asset against the canonical
// grammar for its kind: assets are URLs or host[:port], endpoints are
// paths or URLs, technologies and identities are short single-line
// values. Anything that does not parse is rejected with the reason - the
// graph record is chassis-canonicalized before it can render anywhere.
func canonicalAssetKey(kind knowledge.EntityKind, key string) (string, error) {
	if len(key) > 300 {
		return "", fmt.Errorf("key exceeds 300 chars - an asset is a host/url, not prose")
	}
	for _, r := range key {
		if r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("key contains control characters")
		}
	}
	switch kind {
	case knowledge.EntityAsset:
		if strings.ContainsAny(key, " \t") {
			return "", fmt.Errorf("asset key must be a url or host[:port], not prose")
		}
		if strings.Contains(key, "://") {
			u, err := url.Parse(key)
			if err != nil || u.Host == "" {
				return "", fmt.Errorf("asset url %q does not parse", key)
			}
			return key, nil
		}
		host := key
		if h, _, err := net.SplitHostPort(key); err == nil {
			host = h
		}
		if host == "" || strings.ContainsAny(host, "/?#") {
			return "", fmt.Errorf("asset key %q is not a host[:port] or url", key)
		}
		return key, nil
	case knowledge.EntityEndpoint:
		if strings.ContainsAny(key, " \t") {
			return "", fmt.Errorf("endpoint key must be a path (/...) or a full url")
		}
		if !strings.HasPrefix(key, "/") && !strings.Contains(key, "://") {
			return "", fmt.Errorf("endpoint key %q must be a path (/...) or a full url", key)
		}
		return key, nil
	case knowledge.EntityTechnology, knowledge.EntityIdentity:
		if len(key) > 200 {
			return "", fmt.Errorf("key exceeds 200 chars for %s", kind)
		}
		return key, nil
	}
	return "", fmt.Errorf("unknown entity kind %q", kind)
}

// canonicalDisplayName bounds the optional display name: single-line,
// bounded, no control characters.
func canonicalDisplayName(name string) error {
	if len(name) > 200 {
		return fmt.Errorf("exceeds 200 chars")
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("contains control characters")
		}
	}
	return nil
}

func (t *insertAssetsTool) Run(ctx context.Context, env *Env, raw json.RawMessage) (*Result, error) {
	if t.kg == nil {
		return nil, fmt.Errorf("insert_assets: not wired to a campaign knowledge graph")
	}
	var a struct {
		Assets []struct {
			Kind string `json:"kind"`
			Key  string `json:"key"`
			Name string `json:"name"`
		} `json:"assets"`
	}
	if err := json.Unmarshal(raw, &a); err != nil {
		return nil, fmt.Errorf("insert_assets: %w", err)
	}
	if len(a.Assets) == 0 || len(a.Assets) > 25 {
		return nil, fmt.Errorf("insert_assets: 1-25 assets per call")
	}
	var created, dupes []string
	validKinds := map[string]bool{
		string(knowledge.EntityAsset):      true,
		string(knowledge.EntityEndpoint):   true,
		string(knowledge.EntityTechnology): true,
		string(knowledge.EntityIdentity):   true,
	}
	for i, in := range a.Assets {
		key := strings.TrimSpace(in.Key)
		if key == "" {
			return nil, fmt.Errorf("insert_assets: asset %d has no key", i)
		}
		if !validKinds[in.Kind] {
			return nil, fmt.Errorf("insert_assets: asset %d has invalid kind %q (asset|endpoint|technology|identity)", i, in.Kind)
		}
		// Canonical grammar AT INSERT: everything an entity carries
		// originates in target-controlled content (HTML, JS, response
		// bodies) - an asset is a host:port/url, not 400 bytes of prose,
		// and an instruction-shaped string must never become a graph
		// record that renders in every planner turn. Sanitize here, not
		// at render.
		key, kerr := canonicalAssetKey(knowledge.EntityKind(in.Kind), key)
		if kerr != nil {
			return nil, fmt.Errorf("insert_assets: asset %d: %w", i, kerr)
		}
		name := strings.TrimSpace(in.Name)
		if name == "" {
			name = key
		}
		if nerr := canonicalDisplayName(name); nerr != nil {
			return nil, fmt.Errorf("insert_assets: asset %d: name: %w", i, nerr)
		}
		ent, err := t.kg.AddEntity(ctx, env.TaskID, knowledge.EntityInput{
			Kind:     knowledge.EntityKind(in.Kind),
			Key:      key,
			Name:     name,
			Producer: "worker",
		})
		if err != nil {
			return nil, fmt.Errorf("insert_assets: asset %d (%s): %w", i, key, err)
		}
		line := fmt.Sprintf("%s %s", ent.Kind, ent.Key)
		if ent.ID != "" {
			line += " -> " + ent.ID
		}
		created = append(created, line)
	}
	return &Result{
		Summary: fmt.Sprintf("assets recorded: %d (%d dedup handled by the chassis)", len(created), len(created)-len(dupes)),
		Output:  []byte(strings.Join(created, "\n")),
	}, nil
}

// addRelationTool is add_relation: the model writes the CAUSAL graph - this
// fact led to that intent, this finding supports that hypothesis. The
// chassis validates kind and endpoints; evidence refs must exist.
type addRelationTool struct{ kg *knowledge.Service }

func (t *addRelationTool) SetKnowledge(kg *knowledge.Service) { t.kg = kg }

func (t *addRelationTool) Name() string { return "add_relation" }
func (t *addRelationTool) Risk() Risk   { return RiskRead }
func (t *addRelationTool) Summary() string {
	return "Record a typed relation between two graph entities (this fact exposes this asset, this finding supports this hypothesis...). Endpoints and evidence refs are validated."
}
func (t *addRelationTool) Describe() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "properties": {
    "from":        {"type": "string", "description": "source entity id"},
    "to":          {"type": "string", "description": "target entity id"},
    "kind":        {"type": "string", "enum": ["exposes", "handled_by", "can_access", "instance_of", "related_to", "tested_by", "produced", "supports", "contradicts", "affects", "depends_on", "hypothesis_of"]},
    "evidence_ids": {"type": "array", "items": {"type": "string"}, "description": "optional: evidence ids backing the relation (max 6)"}
  },
  "required": ["from", "to", "kind"]
}`)
}

func (t *addRelationTool) Run(ctx context.Context, env *Env, raw json.RawMessage) (*Result, error) {
	if t.kg == nil {
		return nil, fmt.Errorf("add_relation: not wired to a campaign knowledge graph")
	}
	var a struct {
		From        string   `json:"from"`
		To          string   `json:"to"`
		Kind        string   `json:"kind"`
		EvidenceIDs []string `json:"evidence_ids"`
	}
	if err := json.Unmarshal(raw, &a); err != nil {
		return nil, fmt.Errorf("add_relation: %w", err)
	}
	if len(a.EvidenceIDs) > 6 {
		return nil, fmt.Errorf("add_relation: at most 6 evidence_ids")
	}
	rel, err := t.kg.AddRelation(ctx, env.TaskID, knowledge.RelationInput{
		From:        strings.TrimSpace(a.From),
		To:          strings.TrimSpace(a.To),
		Kind:        knowledge.RelationKind(a.Kind),
		Producer:    "worker",
		EvidenceIDs: a.EvidenceIDs,
	})
	if err != nil {
		return nil, fmt.Errorf("add_relation: %w", err)
	}
	return &Result{Summary: fmt.Sprintf("relation %s (%s -%s-> %s)", rel.ID, rel.From, rel.Kind, rel.To), Output: []byte(rel.ID)}, nil
}

// graphOverviewTool is graph_overview: the worker's window on the whole
// campaign - counts, entities, coverage, recent evidence - so a pass plans
// into the gaps instead of re-enumerating recorded ground.
type graphOverviewTool struct{ kg *knowledge.Service }

func (t *graphOverviewTool) SetKnowledge(kg *knowledge.Service) { t.kg = kg }

func (t *graphOverviewTool) Name() string { return "graph_overview" }
func (t *graphOverviewTool) Risk() Risk   { return RiskRead }
func (t *graphOverviewTool) Summary() string {
	return "Situational snapshot of the campaign's knowledge graph: counts, recorded entities (RECON MAP), coverage cells, recent evidence, hypotheses. Read this before planning what to record."
}
func (t *graphOverviewTool) Describe() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{}}`)
}

// clipText is the one-line, bounded rendering shared by the overview lists.
func clipText(s string, n int) string {
	s = strings.TrimSpace(strings.ReplaceAll(s, "\n", " "))
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

func (t *graphOverviewTool) Run(ctx context.Context, env *Env, raw json.RawMessage) (*Result, error) {
	if t.kg == nil {
		return nil, fmt.Errorf("graph_overview: not wired to a campaign knowledge graph")
	}
	snap, err := t.kg.Snapshot(ctx, env.TaskID)
	if err != nil {
		return nil, fmt.Errorf("graph_overview: %w", err)
	}
	out := map[string]any{
		"counts": map[string]int{
			"entities": len(snap.Entities), "relations": len(snap.Relations),
			"evidence": len(snap.Evidence), "findings": len(snap.Findings),
			"coverage": len(snap.Coverage), "attempts": len(snap.Attempts),
		},
	}
	entities := make([]map[string]string, 0, len(snap.Entities))
	for i, e := range snap.Entities {
		if i >= 24 {
			entities = append(entities, map[string]string{"note": fmt.Sprintf("... and %d more (use get_node)", len(snap.Entities)-24)})
			break
		}
		name := e.Name
		if name == "" {
			name = e.Key
		}
		entities = append(entities, map[string]string{"id": e.ID, "kind": string(e.Kind), "name": name})
	}
	out["entities"] = entities
	cover := make([]map[string]string, 0, len(snap.Coverage))
	for i, c := range snap.Coverage {
		if i >= 8 {
			break
		}
		cover = append(cover, map[string]string{"state": string(c.State), "question": c.Question, "method": c.Method})
	}
	out["coverage"] = cover
	evids := make([]map[string]string, 0, len(snap.Evidence))
	for i, ev := range snap.Evidence {
		if i >= 8 {
			break
		}
		evids = append(evids, map[string]string{"id": ev.ID, "kind": string(ev.Kind), "trust": ev.Trust, "summary": clipText(ev.Summary, 120)})
	}
	out["recent_evidence"] = evids
	hyps := make([]map[string]string, 0, len(snap.Hypotheses))
	for i, h := range snap.Hypotheses {
		if i >= 6 {
			break
		}
		hyps = append(hyps, map[string]string{"id": h.ID, "status": string(h.Status), "statement": clipText(h.Statement, 120)})
	}
	out["hypotheses"] = hyps
	findings := make([]map[string]string, 0, len(snap.Findings))
	for i, f := range snap.Findings {
		if i >= 8 {
			break
		}
		findings = append(findings, map[string]string{"id": f.ID, "status": string(f.Status), "severity": f.Severity, "title": clipText(f.Title, 100)})
	}
	out["findings"] = findings
	b, err := json.Marshal(out)
	if err != nil {
		return nil, fmt.Errorf("graph_overview: %w", err)
	}
	return &Result{Summary: "graph overview", Output: b}, nil
}

// getNodeTool is get_node: full detail of one entity, finding, evidence,
// relation or hypothesis by id.
type getNodeTool struct{ kg *knowledge.Service }

func (t *getNodeTool) SetKnowledge(kg *knowledge.Service) { t.kg = kg }

func (t *getNodeTool) Name() string { return "get_node" }
func (t *getNodeTool) Risk() Risk   { return RiskRead }
func (t *getNodeTool) Summary() string {
	return "Fetch the full detail of one knowledge-graph node by id (entity, finding, evidence, relation or hypothesis)."
}
func (t *getNodeTool) Describe() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "properties": {
    "id": {"type": "string", "description": "the node id (ent_..., find_..., ev_..., rel_..., hyp_..., att_...); the 8-char short id the case file renders is accepted"}
  },
  "required": ["id"]
}`)
}

func (t *getNodeTool) Run(ctx context.Context, env *Env, raw json.RawMessage) (*Result, error) {
	if t.kg == nil {
		return nil, fmt.Errorf("get_node: not wired to a campaign knowledge graph")
	}
	var a struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(raw, &a); err != nil {
		return nil, fmt.Errorf("get_node: %w", err)
	}
	id := strings.TrimSpace(a.ID)
	if id == "" {
		return nil, fmt.Errorf("get_node: id is required")
	}
	snap, err := t.kg.Snapshot(ctx, env.TaskID)
	if err != nil {
		return nil, fmt.Errorf("get_node: %w", err)
	}
	// Resolve the 8-char short id the case file renders to a full id. An
	// ambiguous short id is reported with its candidates so the model can pick;
	// a miss falls through to the "not found" render below.
	if full, rerr := snap.ResolveNodeID(id); rerr == nil {
		id = full
	} else {
		var amb *knowledge.AmbiguousIDError
		if errors.As(rerr, &amb) {
			out, _ := json.Marshal(map[string]any{"error": rerr.Error(), "candidates": amb.Matches})
			return &Result{Summary: "node " + id + " ambiguous", Output: out}, nil
		}
	}
	// node stays nil until a family matches, so every lookup below is reached
	// (a non-nil initializer here was a latent bug: it made all but the first
	// loop dead code).
	var node any
	for _, e := range snap.Entities {
		if e.ID == id {
			node = e
			break
		}
	}
	if node == nil {
		for _, f := range snap.Findings {
			if f.ID == id {
				node = f
				break
			}
		}
	}
	if node == nil {
		for _, ev := range snap.Evidence {
			if ev.ID == id {
				node = ev
				break
			}
		}
	}
	if node == nil {
		for _, r := range snap.Relations {
			if r.ID == id {
				node = r
				break
			}
		}
	}
	if node == nil {
		for _, h := range snap.Hypotheses {
			if h.ID == id {
				node = h
				break
			}
		}
	}
	if node == nil {
		for _, a := range snap.Attempts {
			if a.ID == id {
				node = a
				break
			}
		}
	}
	if node == nil {
		node = map[string]string{"error": "not found: " + id}
	}
	b, err := json.Marshal(node)
	if err != nil {
		return nil, fmt.Errorf("get_node: %w", err)
	}
	return &Result{Summary: "node " + id, Output: b}, nil
}

// CampaignGraphTools returns the knowledge-graph tools unwired: the runtime
// assigns the campaign's knowledge service after registry assembly.
func CampaignGraphTools() []Tool {
	return []Tool{&factTool{}, &insertAssetsTool{}, &addRelationTool{}, &graphOverviewTool{}, &getNodeTool{}}
}
