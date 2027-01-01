package orchestrator

import (
	"context"
	"fmt"
	"log"
	"sort"
	"strings"
	"time"

	"github.com/BakitGumana/zerqon/internal/core"
	"github.com/BakitGumana/zerqon/internal/knowledge"
)

// rejectGuard ends a campaign whose planner cannot produce usable decisions.
// It trips on `limit` refusals in a row, and also when half of the recent
// decisions were refused: a planner alternating good and bad turns never
// builds a run, but still spends half the budget on refusals.
type rejectGuard struct {
	limit  int
	run    int
	recent []bool // newest last, true = refused
}

func (g *rejectGuard) record(refused bool) {
	if refused {
		g.run++
	} else {
		g.run = 0
	}
	g.recent = append(g.recent, refused)
	if window := 4 * g.limit; len(g.recent) > window {
		g.recent = g.recent[len(g.recent)-window:]
	}
}

func (g *rejectGuard) tripped() bool {
	n := 0
	for _, refused := range g.recent {
		if refused {
			n++
		}
	}
	return g.run >= g.limit || n >= 2*g.limit
}

// finishRefused closes a campaign the reject guard ended. Findings already
// on the board are a result: with any recorded the task is done, and the
// report says why it stopped. Without them the campaign failed.
func (e *Engine) finishRefused(ctx context.Context, ks *knowledge.Service, taskID, lastRefusal string) {
	e.drainInFlight(ctx, taskID)
	if ctx.Err() != nil {
		return
	}
	var brief []FindingBrief
	if e.deps.FindingsForPlanner != nil {
		brief = e.deps.FindingsForPlanner(ctx, taskID)
	}
	snap, _ := ks.Snapshot(ctx, taskID)
	n := countFindings(brief, snap)
	reason, status := core.ReasonError, core.TaskFailed
	if n > 0 {
		reason, status = core.ReasonPlannerRefused, core.TaskDone
		e.addFinishReport(ctx, taskID, reason, fmt.Sprintf(
			"The campaign was closed by the engine, not by the planner: too many planner decisions were refused (last refusal: %s). "+
				"The %d finding(s) recorded before that stand. The task goal was not declared reached, and any goal still open was not resolved.",
			truncateStr(lastRefusal, 300), n))
	}
	e.planTrace(ctx, "plan", map[string]any{
		"action": "finish", "reason": "planner decisions repeatedly refused", "findings": n,
	})
	e.finish(reason, status)
}

// addFinishReport persists the closing statement the final report quotes.
func (e *Engine) addFinishReport(ctx context.Context, taskID string, reason core.TerminalReason, report string) {
	if e.deps.Graph == nil || e.deps.Graph.Store() == nil {
		return
	}
	_ = e.deps.Graph.Store().AddEvent(ctx, &core.TaskEvent{
		TaskID: taskID, Kind: "planner_finish_report",
		Payload:   map[string]any{"report": report, "reason": string(reason)},
		CreatedAt: time.Now().UTC(),
	})
}

// recordGoal adds one goal to the todolist and the canonical graph.
func (e *Engine) recordGoal(ctx context.Context, ks *knowledge.Service, task *core.Task, g *core.Goal) error {
	g.TaskID = task.ID
	if err := e.addGoal(ctx, g); err != nil {
		return err
	}
	if _, err := ks.AddGoal(ctx, task.ID, knowledge.GoalInput{
		ID: g.ID, Title: g.Title, Body: g.Body, DependsOn: g.DependsOn,
	}); err != nil {
		log.Printf("orchestrator: strict knowledge add goal: %v", err)
	}
	e.tracePlanningStep(ctx, ks, task, "add_goal", g.Title)
	return nil
}

// goalEvidence returns the trusted evidence observed by attempts that worked
// on the goal, recorded since the goal exists, plus how much trusted
// evidence the whole campaign holds. known is false when the canonical graph
// has no such goal: its creation time is then unknown, so nothing is scoped.
func goalEvidence(snap *knowledge.Snapshot, goalID string) (scoped []string, campaign int, known bool) {
	var created time.Time
	for _, g := range snap.Goals {
		if g.ID == goalID {
			created, known = g.CreatedAt, true
		}
	}
	trusted := map[string]bool{}
	for _, ev := range snap.Evidence {
		switch ev.Trust {
		case "tool", "sensor", "imported", "observation":
			campaign++
			// CreatedAt, not Seq: a goal's Seq moves with its status.
			trusted[ev.ID] = known && !ev.RecordedAt.Before(created)
		}
	}
	for _, a := range snap.Attempts {
		if a.GoalID != goalID {
			continue
		}
		for _, id := range a.EvidenceIDs {
			if trusted[id] {
				trusted[id] = false // an id two attempts share counts once
				scoped = append(scoped, id)
			}
		}
	}
	return scoped, campaign, known
}

// missingAuthContext refuses an intent that does not say who it acts as once
// the campaign knows identities. Defaulting it would file "as admin" and
// "as anonymous" under one signature, and refuse the second as a repeat.
func missingAuthContext(snap *knowledge.Snapshot, in *core.Intent) string {
	if snap == nil || strings.TrimSpace(in.AuthContext) != "" {
		return ""
	}
	var known []string
	for _, en := range snap.Entities {
		if en.Kind == knowledge.EntityIdentity && len(known) < 5 {
			known = append(known, truncateStr(orDefault(en.Name, en.Key), 40))
		}
	}
	if len(known) == 0 {
		return ""
	}
	return `has no auth_context, but the campaign has recorded identities (` + strings.Join(known, ", ") +
		`) - set auth_context to "anonymous" or to the identity this test acts as`
}

// soleOpenGoal returns the id of the only open goal, or "" when the choice
// would be ambiguous.
func soleOpenGoal(goals []core.Goal) string {
	id := ""
	for _, g := range goals {
		if g.Status != core.GoalOpen {
			continue
		}
		if id != "" {
			return ""
		}
		id = g.ID
	}
	return id
}

func sortedJoin(words []string) string {
	sort.Strings(words)
	return strings.Join(words, " ")
}
