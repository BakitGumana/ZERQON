package tools

// The load_skill tool (roadmap phase 3): the model's on-demand window into
// the skills package's markdown playbooks. Direct name lookup when the
// model knows which pack it wants; retrieval by query otherwise - embedding
// similarity when the run has a model with embeddings, keyword scoring
// always. RiskRead: reading knowledge touches nothing.

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/IloveSinigang666/zerqon/internal/skills"
)

// SkillTool serves one pack corpus.
type SkillTool struct {
	Store *skills.Store
	// Embed is the optional embedding function (the run's model). When set
	// and the store has been enriched, queries embed for similarity.
	Embed func(ctx context.Context, texts []string) ([][]float32, error)
}

func (t *SkillTool) Name() string { return "load_skill" }
func (t *SkillTool) Risk() Risk   { return RiskRead }

func (t *SkillTool) Summary() string {
	return "load a knowledge pack by name, or the most relevant pack for a query (methodologies, tool playbooks)"
}

func (t *SkillTool) Describe() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "properties": {
    "name":  {"type": "string", "description": "exact pack name (from the briefing's skill list)"},
    "query": {"type": "string", "description": "what you need expertise on, e.g. \"second-order sqli\""}
  }
}`)
}

type loadSkillArgs struct {
	Name  string `json:"name,omitempty"`
	Query string `json:"query,omitempty"`
}

// MaxSkillChars bounds one pack's contribution to the context window.
const MaxSkillChars = 8000

func (t *SkillTool) Run(ctx context.Context, env *Env, raw json.RawMessage) (*Result, error) {
	var a loadSkillArgs
	if err := json.Unmarshal(raw, &a); err != nil {
		return nil, fmt.Errorf("load_skill: args: %w", err)
	}
	if t.Store == nil || t.Store.Count() == 0 {
		return &Result{Summary: "no skill packs installed",
			Output: []byte("(no skill packs are installed; proceed from your own methodology)")}, nil
	}

	// Direct name wins.
	if name := strings.TrimSpace(a.Name); name != "" {
		sk, ok := t.Store.Get(name)
		if !ok {
			return &Result{Summary: "unknown pack " + name,
				Output: []byte(fmt.Sprintf("no pack named %q - available: %s", name, strings.Join(t.Store.Names(), ", ")))}, nil
		}
		return renderSkill(sk, "loaded by name"), nil
	}

	// Retrieval by query: embed when possible, keywords always.
	query := strings.TrimSpace(a.Query)
	if query == "" {
		return nil, fmt.Errorf("load_skill: give name or query")
	}
	var best []skills.Skill
	if t.Embed != nil {
		if vecs, err := t.Embed(ctx, []string{query}); err == nil && len(vecs) == 1 {
			if hits := t.Store.RelevantWithVector(vecs[0], 1); len(hits) > 0 {
				best = hits
			}
		}
	}
	if len(best) == 0 {
		best = t.Store.Relevant(query, 1)
	}
	if len(best) == 0 {
		return &Result{Summary: "no relevant pack", Output: []byte("(nothing relevant)")}, nil
	}
	return renderSkill(best[0], "matched by query"), nil
}

func renderSkill(sk skills.Skill, how string) *Result {
	body := sk.Body
	truncated := ""
	if len(body) > MaxSkillChars {
		body = body[:MaxSkillChars]
		truncated = "\n…(truncated; read the full pack from " + sk.Path + " with files)"
	}
	return &Result{
		Summary: fmt.Sprintf("skill %q (%s): %d chars", sk.Name, how, len(sk.Body)),
		Output:  []byte("# " + sk.Name + "\n" + body + truncated),
	}
}
