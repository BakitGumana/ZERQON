package orchestrator

// The recon worker (AI-planned recon): a recon intent is an AGENTIC mapping
// pass - the model decides the discovery steps (http probes, browser reads,
// endpoint extraction) instead of one fixed ladder running the same sweep
// regardless of the objective. Mapping was the one corner of the campaign
// the planner could not aim; now a recon intent is a mission with its own
// objective ("enumerate the api surface", "map the auth endpoints") and the
// worker pool runs several in parallel.
//
// There is no deterministic worker in v2: the v1 ladder and its run_module
// bridge were removed - the campaign's brain is the model, the code is the
// skeleton and the hands.
//
// Discipline (inherited and forced):
//   - the pass runs with writes REFUSED (recon never changes target state)
//     and spawn disabled, regardless of the run's AllowWrites;
//   - the mode ceiling stays the task's mode - a campaign never escalates
//     itself;
//   - hosts the pass reports get the same async DNS/HTTP fact harvest the
//     ladder used, so the planner's RECON MAP fills in no matter who
//     discovered the host.

import (
	"context"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"sync"

	"github.com/BakitGumana/zerqon/internal/core"
	"github.com/BakitGumana/zerqon/internal/knowledge"
)

// reconMapBounds keep the map briefing and the planner section small even on
// wide inventories: the map's job is to name the ground, not to list it all.
const (
	reconMapAssets    = 12
	reconMapEndpoints = 16
	reconMapTech      = 10
	reconMapIdentity  = 6
)

// ReconWorker runs recon intents as agentic mapping passes.
type ReconWorker struct {
	*ExploiterWorker
	// Knowledge renders the RECON MAP briefing (the campaign's recorded
	// entities) the pass grounds on. Nil = briefing without the map.
	Knowledge *knowledge.Service
	// Enrich receives every host the pass reports so the async DNS/HTTP
	// fact harvest fills the RECON MAP no matter who discovered the host.
	// Nil = no enrichment.
	Enrich interface{ Submit(host string) }

	// enrichMu guards enrichSeen (the pass runs on worker goroutines).
	enrichMu   sync.Mutex
	enrichSeen map[string]bool
}

// NewReconWorker wires the recon map briefing onto the delegated pass.
func NewReconWorker(pass *ExploiterWorker) *ReconWorker {
	w := &ReconWorker{ExploiterWorker: pass, enrichSeen: map[string]bool{}}
	pass.Briefing = w.reconMapBrief
	return w
}

// Act implements Worker: one agentic mapping pass per intent.
func (w *ReconWorker) Act(ctx context.Context, work *WorkContext) (Action, error) {
	action, err := w.ExploiterWorker.Act(ctx, work)
	w.enrichFromFindings(ctx, work)
	return action, err
}

// enrichFromFindings submits the campaign target and every host the pass's
// findings landed on for the async fact harvest. Submit is cheap, never
// blocks, and the enricher harvests each host once per campaign - repeats
// are noise it already ignores; the seen-set only spares the store a read.
func (w *ReconWorker) enrichFromFindings(ctx context.Context, work *WorkContext) {
	if w.Enrich == nil || w.Store == nil {
		return
	}
	taskID := work.Intent.TaskID
	if taskID == "" && work.Task != nil {
		taskID = work.Task.ID
	}
	if taskID == "" {
		return
	}
	w.enrichMu.Lock()
	defer w.enrichMu.Unlock()
	submit := func(host string) {
		host = strings.TrimSpace(host)
		if host == "" || w.enrichSeen[host] {
			return
		}
		w.enrichSeen[host] = true
		w.Enrich.Submit(host)
	}
	if work.Task != nil {
		submit(work.Task.Target)
	}
	findings, ferr := w.Store.ListFindings(taskID)
	if ferr != nil {
		return
	}
	for _, f := range findings {
		submit(hostOfAsset(f.Asset))
	}
}

// reconMapBrief renders the RECON MAP for the pass briefing.
func (w *ReconWorker) reconMapBrief(ctx context.Context, work *WorkContext) string {
	if w.Knowledge == nil || work.Task == nil {
		return ""
	}
	snap, err := w.Knowledge.Snapshot(ctx, work.Task.ID)
	if err != nil {
		return ""
	}
	var b strings.Builder
	writeReconMap(&b, snap.Entities)
	return strings.TrimSpace(b.String())
}

// writeReconMap renders the campaign's recorded entity inventory as a bounded
// section. Shared by the recon pass briefing and the planner's case file:
// both must plan INTO the gaps instead of re-enumerating recorded ground.
func writeReconMap(b *strings.Builder, entities []knowledge.Entity) {
	var assets, endpoints, tech, identities []string
	for _, e := range entities {
		name := strings.TrimSpace(e.Name)
		if name == "" {
			name = e.Key
		}
		// Per-value hard cap + entity source ref: every value here
		// originated in target-controlled content, so each renders
		// bounded and traceable to its graph record - a suspicious line
		// can always be walked back to ent_<id>, never mistaken for the
		// engine's own instructions.
		name = truncateReconValue(name, 120)
		if e.ID != "" {
			name += " [ent:" + shortID(e.ID) + "]"
		}
		switch e.Kind {
		case knowledge.EntityAsset:
			assets = append(assets, name)
		case knowledge.EntityEndpoint:
			endpoints = append(endpoints, name)
		case knowledge.EntityTechnology:
			tech = append(tech, name)
		case knowledge.EntityIdentity:
			identities = append(identities, name)
		}
	}
	b.WriteString("RECON MAP (entities this campaign already recorded - plan into the gaps; re-enumerating listed ground wastes the operator's budget):\n")
	writeKind := func(label string, list []string, cap int) {
		if len(list) == 0 {
			return
		}
		sort.Strings(list)
		shown := list
		more := 0
		if len(shown) > cap {
			more = len(shown) - cap
			shown = shown[:cap]
		}
		line := fmt.Sprintf("  %s (%d): %s", label, len(list), strings.Join(shown, ", "))
		if more > 0 {
			line += fmt.Sprintf(" - and %d more", more)
		}
		b.WriteString(line + "\n")
	}
	writeKind("assets", assets, reconMapAssets)
	writeKind("endpoints", endpoints, reconMapEndpoints)
	writeKind("technologies", tech, reconMapTech)
	writeKind("identities", identities, reconMapIdentity)
	if len(assets)+len(endpoints)+len(tech)+len(identities) == 0 {
		b.WriteString("  (nothing recorded yet - nothing has been mapped; a recon intent should run before exploit intents can aim at anything)\n")
	}
}

// hostOfAsset extracts a submittable host from an asset/finding reference
// (URL, host:port or bare host). "" when nothing host-shaped is there.
func hostOfAsset(ref string) string {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return ""
	}
	if strings.Contains(ref, "://") {
		if u, err := url.Parse(ref); err == nil && u.Host != "" {
			return u.Host
		}
	}
	// host:port / bare host - cut a path if one rode along.
	if i := strings.IndexAny(ref, "/?#"); i >= 0 {
		ref = ref[:i]
	}
	if ref == "" || strings.ContainsAny(ref, " \t\n") {
		return ""
	}
	return ref
}

// truncateReconValue bounds one RECON MAP value and strips line
// structure: a value is a host, path, fingerprint or principal - never
// multi-line prose.
func truncateReconValue(v string, n int) string {
	v = strings.TrimSpace(v)
	v = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == '\t' || r < 0x20 {
			return ' '
		}
		return r
	}, v)
	if len(v) <= n {
		return v
	}
	return v[:n-1] + "…"
}

// passAllowWrites decides a pass's write posture: recon never writes,
// whatever the run allows - mapping must not be able to change target
// state. Other passes get the operator's choice only when the planner
// declared the mutation, because only those hold the host's mutation lease.
func passAllowWrites(runAllows bool, in core.Intent) bool {
	return runAllows && in.Mutation && kindOf(in) != IntentKindRecon
}
