package orchestrator

// Capability ledger + program-computed attack state (Phase 3.2):
// workers record exploitation capabilities - a power the campaign has
// obtained over the target (an actor can now do an action on an object) -
// and the engine rolls them into a per-host CAPABILITIES view with NO
// model: proven accesses, saved accounts, hosts one host leads to. The
// planner plans from capability gaps instead of noticing prose.
//
// Secrets never enter the ledger: the evidence is a POINTER (finding id,
// traffic id) plus a short class word, never the credential material
// itself. The case file renders names and pointers only.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"

	"github.com/IloveSinigang666/zerqon/internal/core"
)

// Capability facts carry this title contract; the structured payload rides
// the body block under capabilityKey (same shape as the observation scope).
const (
	capabilityTitle   = "Capability"
	capabilityKey     = "capability"
	capabilityDepth   = 40  // newest capability facts scanned per build
	capabilityHosts   = 12  // hosts rendered in the case file
	capabilityEntries = 6   // per-host entries per list
	capabilityMaxText = 140 // bound for holder/verb/object/precondition
)

// Capability is one power over the target, code-validated.
type Capability struct {
	Status       string `json:"status"` // held | required | closed
	Holder       string `json:"holder"` // actor/principal that has or needs it
	Verb         string `json:"verb"`   // action verb
	Object       string `json:"object"` // target object
	Precondition string `json:"precondition,omitempty"`
	Evidence     string `json:"evidence"`   // pointer text (finding id / traffic id), never a secret
	Confidence   string `json:"confidence"` // observed | inferred
	CloseReason  string `json:"close_reason,omitempty"`
}

// NormalizeCapability validates and bounds a capability. Honest errors:
// missing mandatory fields and unknown statuses are refused, never padded.
func NormalizeCapability(c *Capability) (*Capability, error) {
	if c == nil {
		return nil, fmt.Errorf("capability: none supplied")
	}
	out := &Capability{
		Status:       strings.ToLower(strings.TrimSpace(c.Status)),
		Holder:       strings.TrimSpace(c.Holder),
		Verb:         strings.TrimSpace(c.Verb),
		Object:       strings.TrimSpace(c.Object),
		Precondition: strings.TrimSpace(c.Precondition),
		Evidence:     strings.TrimSpace(c.Evidence),
		Confidence:   strings.ToLower(strings.TrimSpace(c.Confidence)),
		CloseReason:  strings.TrimSpace(c.CloseReason),
	}
	if out.Status == "" {
		out.Status = "held"
	}
	switch out.Status {
	case "held", "required", "closed":
	default:
		return nil, fmt.Errorf("capability: status must be held, required, or closed")
	}
	if out.Holder == "" || out.Verb == "" || out.Object == "" {
		return nil, fmt.Errorf("capability: holder, verb and object are required")
	}
	if out.Evidence == "" || out.Confidence == "" {
		return nil, fmt.Errorf("capability: evidence and confidence are mandatory")
	}
	if out.Confidence != "observed" && out.Confidence != "inferred" {
		return nil, fmt.Errorf("capability: confidence must be observed or inferred")
	}
	if out.Status == "closed" && out.CloseReason == "" {
		return nil, fmt.Errorf("capability: close_reason is required when status=closed")
	}
	for name, v := range map[string]string{
		"holder": out.Holder, "verb": out.Verb, "object": out.Object,
		"precondition": out.Precondition, "evidence": out.Evidence, "close_reason": out.CloseReason,
	} {
		if len([]rune(v)) > capabilityMaxText {
			return nil, fmt.Errorf("capability: %s too long (max %d)", name, capabilityMaxText)
		}
	}
	return out, nil
}

// capabilityOf extracts the structured capability from a fact body.
func capabilityOf(body string) (*Capability, bool) {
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
	rawCap, ok := wrap[capabilityKey]
	if !ok {
		return nil, false
	}
	var c Capability
	if json.Unmarshal(rawCap, &c) != nil {
		return nil, false
	}
	return &c, true
}

// hostOfCapability extracts the host a capability names, from its object
// or precondition when either carries a URL-ish value, else "". This is a
// display grouping aid, not a security control.
func hostOfCapability(c *Capability) string {
	for _, s := range []string{c.Object, c.Precondition} {
		s = strings.TrimSpace(s)
		if s == "" || !strings.Contains(s, ".") {
			continue
		}
		// Pull the first token that looks like host[.domain]: the object
		// may be a URL, a host, or prose naming one. url.Parse cannot read
		// prose; a token scan reads all three.
		for _, field := range strings.Fields(s) {
			token := strings.Trim(field, ",;()[]\"'")
			if !strings.Contains(token, ".") {
				continue
			}
			raw := token
			if !strings.Contains(raw, "://") {
				raw = "http://" + raw
			}
			if u, err := url.Parse(raw); err == nil && u.Hostname() != "" && strings.Contains(u.Hostname(), ".") {
				return strings.ToLower(u.Hostname())
			}
		}
	}
	return ""
}

// HostCapabilities is one host's program-computed attack state.
type HostCapabilities struct {
	Host       string
	Held       []string // "holder can verb object (evidence)" - proven, newest first
	Required   []string // capabilities an open goal needs
	Principals []string // distinct holders with held capabilities ("saved accounts")
}

// hostCapabilities rolls the task's capability facts into the per-host
// view. No model: statuses supersede (newest fact for the same
// holder+verb+object wins - a closed capability stops counting as held),
// and dedup keeps the newest line per identity.
func hostCapabilities(nodes []core.ExplorationNode) []HostCapabilities {
	type ident struct{ holder, verb, object string }
	type entry struct {
		cap  *Capability
		node core.ExplorationNode
	}
	newest := map[ident]*entry{}
	order := []ident{}
	for i := len(nodes) - 1; i >= 0; i-- { // newest first
		n := nodes[i]
		// The title is a human line ("Capability: holder can verb object")
		// - the structured payload is the block. Match on the title
		// contract's prefix.
		if n.Kind != core.NodeFact || !strings.HasPrefix(n.Title, capabilityTitle+":") {
			continue
		}
		c, ok := capabilityOf(n.Body)
		if !ok {
			continue
		}
		id := ident{strings.ToLower(c.Holder), strings.ToLower(c.Verb), strings.ToLower(c.Object)}
		if _, seen := newest[id]; seen {
			continue // the newest fact for this identity already won
		}
		newest[id] = &entry{cap: c, node: n}
		order = append(order, id)
	}
	byHost := map[string]*HostCapabilities{}
	var hosts []string
	get := func(host string) *HostCapabilities {
		if host == "" {
			host = "(unspecified host)"
		}
		hc := byHost[host]
		if hc == nil {
			hc = &HostCapabilities{Host: host}
			byHost[host] = hc
			hosts = append(hosts, host)
		}
		return hc
	}
	for _, id := range order {
		e := newest[id]
		c := e.cap
		host := hostOfCapability(c)
		hc := get(host)
		line := fmt.Sprintf("%s can %s %s", c.Holder, c.Verb, c.Object)
		if c.Precondition != "" {
			line += " (after " + c.Precondition + ")"
		}
		line += " [" + c.Evidence + "]"
		switch c.Status {
		case "held":
			if len(hc.Held) < capabilityEntries {
				hc.Held = append(hc.Held, line)
			}
			if !contains(hc.Principals, c.Holder) && len(hc.Principals) < capabilityEntries {
				hc.Principals = append(hc.Principals, c.Holder)
			}
		case "required":
			if len(hc.Required) < capabilityEntries {
				hc.Required = append(hc.Required, line)
			}
		}
	}
	sort.Strings(hosts)
	out := make([]HostCapabilities, 0, len(hosts))
	for _, h := range hosts {
		hc := byHost[h]
		if hc == nil || (len(hc.Held) == 0 && len(hc.Required) == 0 && len(hc.Principals) == 0) {
			continue
		}
		out = append(out, *hc)
	}
	if len(out) > capabilityHosts {
		out = out[:capabilityHosts]
	}
	return out
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if strings.EqualFold(v, s) {
			return true
		}
	}
	return false
}

// capabilityView reads the task's newest facts and rolls the per-host
// capabilities view. Store failures degrade to no view.
func (e *Engine) capabilityView(ctx context.Context) []HostCapabilities {
	if e.deps.Graph == nil || e.task == nil {
		return nil
	}
	nodes, err := e.deps.Graph.Nodes(ctx, e.task.ID)
	if err != nil || len(nodes) == 0 {
		return nil
	}
	if len(nodes) > capabilityDepth {
		nodes = nodes[len(nodes)-capabilityDepth:]
	}
	return hostCapabilities(nodes)
}
