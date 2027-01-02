package orchestrator

// Gate constants (Phase 4.2): immutable route facts - "auth
// required", "WAF blocks this" - recorded by worker passes as GATE facts.
// A planner intent targeting a gated host+path is REFUSED with a
// correction naming the gate fact id, unless it cites that id
// (gate_ref) - the planner must show it read the gate and has a plan for
// reopening. Dead ends become search-space, not a command blacklist: the
// gate is data the model works with, and citing it is the model's own
// decision to spend effort there.

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/BakitGumana/zerqon/internal/core"
)

// Gate bounds + contracts.
const (
	gateTitle   = "Gate"
	gateKey     = "gate"
	gateMaxText = 160
)

// Gate is one immutable route fact, code-validated.
type Gate struct {
	Host   string `json:"host"`   // the gated host (empty = any host)
	Path   string `json:"path"`   // the gated route
	Reason string `json:"reason"` // why: auth required | WAF blocks | ...
}

// NormalizeGate validates a gate payload. Host may be empty (a path-only
// gate applies on every host), path and reason may not.
func NormalizeGate(g *Gate) (*Gate, error) {
	if g == nil {
		return nil, fmt.Errorf("gate: none supplied")
	}
	out := &Gate{
		Host:   strings.ToLower(strings.TrimSpace(g.Host)),
		Path:   strings.TrimSpace(g.Path),
		Reason: strings.TrimSpace(g.Reason),
	}
	if out.Path == "" || out.Reason == "" {
		return nil, fmt.Errorf("gate: path and reason are required")
	}
	if !strings.HasPrefix(out.Path, "/") {
		out.Path = "/" + out.Path
	}
	for name, v := range map[string]string{"host": out.Host, "path": out.Path, "reason": out.Reason} {
		if len([]rune(v)) > gateMaxText {
			return nil, fmt.Errorf("gate: %s too long (max %d)", name, gateMaxText)
		}
	}
	return out, nil
}

// gateOf extracts the structured gate from a fact body (same block shape
// as the capability and observation scopes).
func gateOf(body string) (*Gate, bool) {
	raw := strings.TrimSpace(body)
	if raw == "" {
		return nil, false
	}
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
	rawGate, ok := wrap[gateKey]
	if !ok {
		return nil, false
	}
	var g Gate
	if json.Unmarshal(rawGate, &g) != nil {
		return nil, false
	}
	return &g, true
}

// CitedGate is one gate fact with the node id the planner must cite.
type CitedGate struct {
	NodeID string
	Gate   *Gate
}

// gatesOf reads the task's newest facts and returns the gate constants
// (newest first - a later pass may refine a route's gate).
func gatesOf(nodes []core.ExplorationNode, limit int) []CitedGate {
	var out []CitedGate
	for i := len(nodes) - 1; i >= 0 && len(out) < limit; i-- {
		n := nodes[i]
		if n.Kind != core.NodeFact || !strings.HasPrefix(n.Title, gateTitle+":") {
			continue
		}
		if g, ok := gateOf(n.Body); ok {
			out = append(out, CitedGate{NodeID: n.ID, Gate: g})
		}
	}
	return out
}

// targetsGate reports whether an intent's objective aims at a gated route:
// the objective mentions the gated path and the hosts line up (a path-only
// gate matches every host; an intent without a host matches any gate's
// host only when the gate is path-only too - an objective naming a path is
// specific enough to trip the gate).
func targetsGate(objective, intentHost, taskHost string, g *Gate) bool {
	if !strings.Contains(strings.ToLower(objective), strings.ToLower(g.Path)) {
		return false
	}
	if g.Host == "" {
		return true
	}
	intentHost = strings.ToLower(strings.TrimSpace(intentHost))
	if intentHost == "" {
		intentHost = strings.ToLower(strings.TrimSpace(taskHost))
	}
	return intentHost == g.Host
}

// gateRefusal returns the correction when an intent aims at a gated route
// without citing that gate's fact id (or citing the wrong one), "" when
// the intent may proceed.
func gateRefusal(objective, intentHost, taskHost, citedRef string, gates []CitedGate) string {
	for _, cg := range gates {
		if !targetsGate(objective, intentHost, taskHost, cg.Gate) {
			continue
		}
		if citedRef == cg.NodeID {
			return "" // the planner cited the gate: it read it and plans for it
		}
		return fmt.Sprintf("route %s%s is GATED (fact %s: %s) - re-probing it is refused; "+
			"cite gate_ref: %s only if you have a concrete plan around the gate",
			orDash(cg.Gate.Host), oneLine(cg.Gate.Path), shortID(cg.NodeID), truncateStr(cg.Gate.Reason, 80),
			shortID(cg.NodeID))
	}
	return ""
}

// targetHostOf is the view task's hostname (the gate host default).
func targetHostOf(view *PlanView) string {
	if view == nil || view.Overview == nil || view.Overview.Task == nil {
		return ""
	}
	return normalizeHost(view.Overview.Task.Target)
}

// renderGatesBrief renders the gate constants for a worker pass brief: the
// routes an earlier pass hit a gate on, so this pass does not waste steps
// re-probing them without a concrete plan around the gate.
func renderGatesBrief(nodes []core.ExplorationNode) string {
	gates := gatesOf(nodes, 8)
	if len(gates) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("GATED ROUTES (immutable route facts recorded by earlier passes - do not waste steps re-probing these unless you have a concrete plan around the gate):\n")
	for _, cg := range gates {
		fmt.Fprintf(&b, "  - %s%s | %s\n",
			orDash(cg.Gate.Host), oneLine(cg.Gate.Path), truncateStr(cg.Gate.Reason, 120))
	}
	return strings.TrimSuffix(b.String(), "\n")
}

// renderOperatorHints renders the operator's mid-run steers for a worker
// pass brief. Hints land in the graph as hint nodes and, until now, only the
// planner's case file surfaced them - the exploiter actually issuing the
// requests never saw the operator's guidance. A hint often IS the method
// (how to tamper, where the trust boundary is), so the worker needs it too.
// Operator steers are rendered intact up to a generous cap; the planner's
// own self-notes are not worker-facing and are skipped here.
func renderOperatorHints(nodes []core.ExplorationNode) string {
	var hints []string
	for _, n := range nodes {
		if n.Kind == core.NodeHint && n.CreatedBy == "operator" && strings.TrimSpace(n.Body) != "" {
			hints = append(hints, strings.TrimSpace(n.Body))
		}
	}
	if len(hints) == 0 {
		return ""
	}
	if len(hints) > 3 {
		hints = hints[len(hints)-3:] // the newest steer loudest
	}
	var b strings.Builder
	b.WriteString("OPERATOR HINTS (direct steering from the human running this campaign - honor them; they often carry the intended method or the trust boundary to attack):\n")
	for _, h := range hints {
		b.WriteString("  - " + truncateNote(h, 4000) + "\n")
	}
	return strings.TrimSuffix(b.String(), "\n")
}

// renderGates renders the gate constants for the case file: the routes a
// planner intent cannot target without citing the gate's fact id.
func renderGates(nodes []core.ExplorationNode) string {
	gates := gatesOf(nodes, 8)
	if len(gates) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("GATES (immutable route facts - a worker recorded these; targeting the route again is REFUSED unless the intent cites gate_ref: <fact id>):\n")
	for _, cg := range gates {
		fmt.Fprintf(&b, "  - %s%s | %s | gate_ref: %s\n",
			orDash(cg.Gate.Host), oneLine(cg.Gate.Path), truncateStr(cg.Gate.Reason, 100), shortID(cg.NodeID))
	}
	return strings.TrimSuffix(b.String(), "\n")
}
