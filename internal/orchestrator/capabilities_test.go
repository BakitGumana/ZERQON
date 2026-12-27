package orchestrator

// Capability ledger tests (Phase 3.2): the payload validates
// honestly, the fact carries the block, the per-host rollup supersedes by
// identity (newest wins, closed stops counting), and the case file renders
// the view.

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/core"
)

func capabilityBody(text string, c *Capability) string {
	raw, _ := json.Marshal(map[string]any{capabilityKey: c})
	return text + "\n" + string(raw)
}

func capabilityNode(title, body string, age time.Duration) core.ExplorationNode {
	return core.ExplorationNode{Kind: core.NodeFact, Title: title, Body: body,
		CreatedAt: time.Now().UTC().Add(-age)}
}

func TestNormalizeCapabilityValidatesHonestly(t *testing.T) {
	base := func() *Capability {
		return &Capability{Holder: "member_session", Verb: "read", Object: "https://api.example/orders",
			Evidence: "finding f-1", Confidence: "Observed"}
	}
	if _, err := NormalizeCapability(nil); err == nil {
		t.Fatal("nil capability accepted")
	}
	for _, mutate := range []func(*Capability){
		func(c *Capability) { c.Status = "wish" },
		func(c *Capability) { c.Holder = "" },
		func(c *Capability) { c.Evidence = "" },
		func(c *Capability) { c.Confidence = "guessed" },
	} {
		c := base()
		mutate(c)
		if _, err := NormalizeCapability(c); err == nil {
			t.Fatalf("malformed capability accepted: %+v", c)
		}
	}
	// closed needs a reason.
	c := base()
	c.Status = "closed"
	if _, err := NormalizeCapability(c); err == nil {
		t.Fatal("closed without close_reason accepted")
	}
	c.CloseReason = "revoked by operator"
	if got, err := NormalizeCapability(c); err != nil || got.Status != "closed" {
		t.Fatalf("valid closed refused: %v", err)
	}
	// Normalization: status/confidence lowercased, whitespace trimmed.
	c = base()
	got, err := NormalizeCapability(c)
	if err != nil || got.Confidence != "observed" {
		t.Fatalf("confidence not normalized: %+v err=%v", got, err)
	}
	// Secrets-shaped evidence is bounded by length, never banned - the
	// pointer contract is the prompt's; the code bounds the size.
	long := strings.Repeat("x", capabilityMaxText+10)
	c = base()
	c.Object = long
	if _, err := NormalizeCapability(c); err == nil {
		t.Fatal("over-long object accepted")
	}
}

func TestHostCapabilitiesSupersedesAndCloses(t *testing.T) {
	orders := func(status, evidence string) *Capability {
		return &Capability{Status: status, Holder: "anon", Verb: "read",
			Object: "https://api.example/orders", Evidence: evidence, Confidence: "observed"}
	}
	nodes := []core.ExplorationNode{
		// Oldest: held with older evidence.
		capabilityNode("Capability: anon can read orders",
			capabilityBody("access proven", orders("held", "traffic t-1")), 3*time.Hour),
		// A different host's capability stays separate.
		capabilityNode("Capability: anon can read admin",
			capabilityBody("admin proven", &Capability{Status: "held", Holder: "admin",
				Verb: "read", Object: "https://admin.example/config", Evidence: "finding f-9",
				Confidence: "observed"}), 2*time.Hour),
		// Same identity, newer fact: supersedes (newest evidence wins).
		capabilityNode("Capability: anon can read orders",
			capabilityBody("re-proven", orders("held", "traffic t-2")), time.Hour),
	}
	view := hostCapabilities(nodes)
	if len(view) != 2 {
		t.Fatalf("hosts = %d, want 2: %+v", len(view), view)
	}
	var api *HostCapabilities
	for i := range view {
		if view[i].Host == "api.example" {
			api = &view[i]
		}
	}
	if api == nil {
		t.Fatalf("api.example missing: %+v", view)
	}
	if len(api.Held) != 1 || !strings.Contains(api.Held[0], "t-2") {
		t.Fatalf("supersede failed, held = %v", api.Held)
	}
	// The newest fact for the identity says closed: it stops counting.
	closed := append(append([]core.ExplorationNode{}, nodes...),
		capabilityNode("Capability: anon can read orders",
			capabilityBody("revoked", func() *Capability {
				c := orders("closed", "trace t-2")
				c.CloseReason = "token revoked"
				return c
			}()), time.Minute))
	view = hostCapabilities(closed)
	for _, hc := range view {
		if hc.Host == "api.example" && len(hc.Held) != 0 {
			t.Fatalf("closed capability still counts as held: %+v", hc)
		}
	}
	// required surfaces as requirement, principals collect holders.
	req := append(append([]core.ExplorationNode{}, nodes...),
		capabilityNode("Capability: planner needs admin",
			capabilityBody("goal requirement", &Capability{Status: "required", Holder: "admin",
				Verb: "impersonate", Object: "https://api.example/admin", Evidence: "goal g-1",
				Confidence: "inferred"}), time.Minute))
	view = hostCapabilities(req)
	for _, hc := range view {
		if hc.Host == "api.example" {
			if len(hc.Required) == 0 || !strings.Contains(hc.Required[0], "impersonate") {
				t.Fatalf("requirement missing: %+v", hc)
			}
			if !contains(hc.Principals, "anon") {
				t.Fatalf("principal anon missing: %+v", hc.Principals)
			}
		}
	}
}

func TestApplyWriteCapabilityE2E(t *testing.T) {
	ctx := context.Background()
	noop := PlannerFunc(func(context.Context, *PlanView) (Decision, error) {
		return Decision{Kind: DecisionNoop}, nil
	})
	idle := WorkerFunc(func(context.Context, *WorkContext) (Action, error) {
		return Action{Kind: ActionFinish}, nil
	})
	env := newTestEnv(t, Config{}, noop, idle)
	if err := env.store.CreateTask(ctx, env.task); err != nil {
		t.Fatal(err)
	}
	env.engine.mu.Lock()
	env.engine.task = env.task
	env.engine.mu.Unlock()
	in := &core.Intent{ID: "intent-cap", TaskID: env.task.ID, Objective: "exploit"}

	err := env.engine.applyWrite(ctx, in, &Write{
		Kind: WriteCapability, Body: "member session reads cross-tenant orders",
		Capability: &Capability{Holder: "member_session", Verb: "read",
			Object: "https://api.example/orders", Evidence: "finding f-1", Confidence: "observed"},
	})
	if err != nil {
		t.Fatal(err)
	}
	// Malformed payload: refused, nothing recorded.
	err = env.engine.applyWrite(ctx, in, &Write{
		Kind: WriteCapability, Body: "bad",
		Capability: &Capability{Holder: "x", Verb: "y", Object: "z"},
	})
	if err == nil {
		t.Fatal("capability without evidence/confidence accepted")
	}

	view := env.engine.capabilityView(ctx)
	if len(view) != 1 || view[0].Host != "api.example" {
		t.Fatalf("capability view = %+v", view)
	}
	if len(view[0].Held) != 1 || !strings.Contains(view[0].Held[0], "member_session can read") ||
		!strings.Contains(view[0].Held[0], "[finding f-1]") {
		t.Fatalf("held line malformed: %+v", view[0])
	}

	// Case file renders the CAPABILITIES section.
	cf := plannerCaseFile(&PlanView{TokensLeft: 100, Capabilities: view})
	if !strings.Contains(cf, "CAPABILITIES") || !strings.Contains(cf, "api.example:") ||
		!strings.Contains(cf, "member_session can read") {
		t.Fatalf("case file missing capabilities:\n%s", cf)
	}
	if !strings.Contains(plannerSystemPrompt, "CAPABILITIES") {
		t.Error("planner system prompt does not explain capabilities")
	}
	if strings.Contains(plannerCaseFile(&PlanView{TokensLeft: 100}), "CAPABILITIES") {
		t.Error("capability section rendered with an empty view")
	}
}
