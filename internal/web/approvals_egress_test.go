package web

// The grant side of live egress control (governance A2 + 3.2): approving a
// pending ask whose pinned host the seed allowlist did not cover widens the
// running task's boundary in the same click - BEFORE the approval settles,
// so the unblocked worker never dials a host the operator just approved and
// the boundary still refused.

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/graph"
	"github.com/IloveSinigang666/zerqon/internal/orchestrator"
	"github.com/IloveSinigang666/zerqon/internal/policy"
	"github.com/IloveSinigang666/zerqon/internal/storage"
)

// grantFakeCtl records grants; the orchestrator.EgressControl grant side.
type grantFakeCtl struct {
	allow      []string
	granted    []string
	denied     []string
	revoked    []string
	grantError error
}

func (f *grantFakeCtl) RevokeAllowed(e string) error { f.revoked = append(f.revoked, e); return nil }
func (f *grantFakeCtl) AddDenied(e string) error     { f.denied = append(f.denied, e); return nil }
func (f *grantFakeCtl) Allowlist() []string          { return append([]string(nil), f.allow...) }
func (f *grantFakeCtl) AllowEgress(e string) error {
	if f.grantError != nil {
		return f.grantError
	}
	f.allow = append(f.allow, e)
	f.granted = append(f.granted, e)
	return nil
}

func grantTestEngine(t *testing.T, ctl orchestrator.EgressControl) *orchestrator.Engine {
	t.Helper()
	eng, err := orchestrator.NewWithDeps(orchestrator.DefaultConfig(), orchestrator.Deps{
		Graph: graph.New(graph.NewMemoryStore()),
		Planner: orchestrator.PlannerFunc(func(context.Context, *orchestrator.PlanView) (orchestrator.Decision, error) {
			return orchestrator.Decision{}, nil
		}),
		Workers: []orchestrator.Worker{
			orchestrator.WorkerFunc(func(context.Context, *orchestrator.WorkContext) (orchestrator.Action, error) {
				return orchestrator.Action{}, nil
			}),
		},
		Egress: ctl,
	})
	if err != nil {
		t.Fatal(err)
	}
	return eng
}

func TestV2ApprovalDecideGrantsEgress(t *testing.T) {
	ctl := &grantFakeCtl{allow: []string{"target.test", "*.target.test"}}
	eng := grantTestEngine(t, ctl)

	srv, st, _ := newApprovalsServer(t, time.Minute)
	srv.v2RunState()["task-eg"] = &v2RunJob{TaskID: "task-eg", State: "running", eng: eng}

	// A pending ask whose call targets an out-of-scope host (the shape the
	// scope gate's ask produces), plus a second already-covered host.
	id, err := (approvalsSink{st}).Insert(context.Background(), &policy.PendingRecord{
		TaskID: "task-eg", Tool: "bash",
		Rendered: `bash nmap -sT offscope.tld`,
		Argv:     []string{"nmap", "-sT", "offscope.tld"},
	})
	if err != nil {
		t.Fatal(err)
	}

	res, out := v2Request(t, srv, http.MethodPost, "/api/v2/approvals/"+id+"/decide",
		map[string]any{"approve": true, "by": "op"})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("decide = %d (%v)", res.StatusCode, out)
	}
	if len(ctl.granted) != 1 || ctl.granted[0] != "offscope.tld" {
		t.Fatalf("granted = %v, want [offscope.tld]", ctl.granted)
	}
	granted, _ := out["egress_granted"].([]any)
	if len(granted) != 1 || granted[0] != "offscope.tld" {
		t.Fatalf("egress_granted in response = %v", out["egress_granted"])
	}
	// The covered target's own host was NOT re-granted (no rebuild for
	// nothing).
	for _, g := range ctl.granted {
		if g == "target.test" {
			t.Fatalf("seed-covered host %q was re-granted", g)
		}
	}
}

func TestV2ApprovalDenyGrantsNothing(t *testing.T) {
	ctl := &grantFakeCtl{allow: []string{"target.test"}}
	eng := grantTestEngine(t, ctl)
	srv, st, _ := newApprovalsServer(t, time.Minute)
	srv.v2RunState()["task-eg2"] = &v2RunJob{TaskID: "task-eg2", State: "running", eng: eng}

	id, err := (approvalsSink{st}).Insert(context.Background(), &policy.PendingRecord{
		TaskID: "task-eg2", Tool: "bash",
		Rendered: `bash nmap -sT offscope.tld`,
		Argv:     []string{"nmap", "-sT", "offscope.tld"},
	})
	if err != nil {
		t.Fatal(err)
	}
	res, out := v2Request(t, srv, http.MethodPost, "/api/v2/approvals/"+id+"/decide",
		map[string]any{"approve": false, "by": "op"})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("decide = %d (%v)", res.StatusCode, out)
	}
	if len(ctl.granted) != 0 {
		t.Fatalf("a denial must grant nothing, got %v", ctl.granted)
	}
}

func TestGrantApprovalEgressNilSafe(t *testing.T) {
	srv, _, _ := newApprovalsServer(t, time.Minute)
	// No task recorded: chat-tier ask (no task id) and unknown task both
	// no-op without touching a boundary.
	if g, w := srv.grantApprovalEgress(context.Background(), nil); g != nil || w != "" {
		t.Fatalf("nil record: %v %q", g, w)
	}
	rec := &storage.PendingApproval{Tool: "bash", Rendered: "bash nmap x.test", Argv: []string{"nmap", "x.test"}}
	if g, w := srv.grantApprovalEgress(context.Background(), rec); g != nil || w != "" {
		t.Fatalf("no task id: %v %q", g, w)
	}
	rec.TaskID = "task-missing"
	if g, w := srv.grantApprovalEgress(context.Background(), rec); g != nil || w != "" {
		t.Fatalf("no live run: %v %q", g, w)
	}
	// A live run with an OPEN posture (no boundary) needs no grant either.
	eng := grantTestEngine(t, nil)
	srv.v2RunState()["task-open"] = &v2RunJob{TaskID: "task-open", State: "running", eng: eng}
	rec.TaskID = "task-open"
	if g, w := srv.grantApprovalEgress(context.Background(), rec); g != nil || w != "" {
		t.Fatalf("open posture: %v %q", g, w)
	}
}
