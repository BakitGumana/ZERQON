package orchestrator

// Observation blindspot detector (Phase 3.1): scoped facts name
// the dimensions they did NOT test; the engine reads the task's recent
// facts, resolves blind spots that a newer conclusive observation on the
// same scope closed, and renders the survivors as the case file's
// OBSERVATION GAPS - so the planner stops re-dispatching covered ground
// and dispatches the untested dimension instead. Purely advisory control
// state: the model still decides; the gaps are feedback it cannot ignore
// silently.

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/IloveSinigang666/zerqon/internal/core"
)

// Blindspot bounds.
const (
	blindspotScanFacts = 200 // newest facts analyzed
	blindspotMaxItems  = 12  // rendered in the case file
	blindspotMaxDims   = 8   // per rendered line
)

// ObservationGap is one scoped observation that still names untested
// dimensions. Untested lists what was NOT tested under the scope.
type ObservationGap struct {
	Host     string
	Path     string
	Method   string
	Actor    string
	Untested []string
}

// scopeOf extracts the structured scope from a fact body, when present.
func scopeOf(body string) (*core.ObservationScope, bool) {
	raw := strings.TrimSpace(body)
	if raw == "" {
		return nil, false
	}
	// The scope block is the last line: a single JSON object. A body whose
	// last line is not the block has no scope (the human text is untouched).
	i := strings.LastIndex(raw, "\n")
	last := raw
	if i >= 0 {
		last = strings.TrimSpace(raw[i+1:])
	}
	if !strings.HasPrefix(last, "{") {
		return nil, false
	}
	var wrap map[string]json.RawMessage
	if json.Unmarshal([]byte(last), &wrap) != nil || len(wrap) != 1 {
		return nil, false
	}
	rawScope, ok := wrap[core.ScopeFactKey]
	if !ok {
		return nil, false
	}
	var s core.ObservationScope
	if json.Unmarshal(rawScope, &s) != nil {
		return nil, false
	}
	return &s, true
}

// blindspots computes the task's observation gaps from its newest facts.
//
// Resolution rule: walking newest-first, a CONCLUSIVE
// observation on a comparable scope resolves every older blind spot of
// that scope - a scope with NO untested dimensions closes the gaps it
// names, and a scope WITH untested dimensions supersedes the older line
// (the newer observation's untested list is the truth). Indeterminate
// scopes (no host, no path) never resolve or supersede anything.
func blindspots(nodes []core.ExplorationNode) []ObservationGap {
	resolved := map[string]bool{}
	var out []ObservationGap
	for i := len(nodes) - 1; i >= 0; i-- { // newest first
		n := nodes[i]
		s, ok := scopeOf(n.Body)
		if !ok {
			continue
		}
		key, comparable := core.ScopeKey(s)
		if !comparable {
			// Indeterminate: render as its own gap, never collide.
			if len(s.UntestedDimensions) > 0 && len(out) < blindspotMaxItems {
				out = append(out, ObservationGap{Untested: s.UntestedDimensions})
			}
			continue
		}
		if resolved[key] {
			continue
		}
		if len(s.UntestedDimensions) == 0 {
			// Conclusive on a comparable scope: close its older gaps.
			resolved[key] = true
			continue
		}
		resolved[key] = true // the newest line for this scope wins
		if len(out) < blindspotMaxItems {
			gap := ObservationGap{Host: s.Host, Path: s.Path, Method: s.Method, Actor: s.Actor}
			dims := s.UntestedDimensions
			if len(dims) > blindspotMaxDims {
				dims = dims[:blindspotMaxDims]
			}
			gap.Untested = append([]string(nil), dims...)
			out = append(out, gap)
		}
	}
	return out
}

// observationGaps reads the task's newest facts and returns the blind
// spots. Failures degrade to no gaps - the planner plans on what it can
// read, and a store error must not strand the wake loop.
func (e *Engine) observationGaps(ctx context.Context) []ObservationGap {
	if e.deps.Graph == nil || e.task == nil {
		return nil
	}
	nodes, err := e.deps.Graph.Nodes(ctx, e.task.ID)
	if err != nil || len(nodes) == 0 {
		return nil
	}
	// Newest first: Nodes returns insertion order, so walk from the end
	// and cap the scan.
	if len(nodes) > blindspotScanFacts {
		nodes = nodes[len(nodes)-blindspotScanFacts:]
	}
	return blindspots(nodes)
}
