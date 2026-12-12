package web

// G1.1 route tests, hermetic over the memory intercept store: rules CRUD
// (incl. argv compound-safety validation), the pending-approval queue, and
// the decide route waking a blocked pipeline Request.

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/policy"
	"github.com/IloveSinigang666/zerqon/internal/storage"
)

// v2List decodes a bare-array response into out.
func v2List(t *testing.T, srv *Server, path string, out any) int {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, bytes.NewReader(nil))
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	res := rec.Result()
	defer res.Body.Close()
	if err := json.NewDecoder(res.Body).Decode(out); err != nil {
		t.Fatalf("decode %s: %v", path, err)
	}
	return res.StatusCode
}

func newApprovalsServer(t *testing.T, timeout time.Duration) (*Server, storage.InterceptStore, *policy.ConsoleApprovals) {
	t.Helper()
	srv := New(nil, "")
	st := storage.NewMemoryInterceptStore()
	ca := policy.NewConsoleApprovals(approvalsSink{st}, timeout)
	srv.V2 = &V2Deps{Intercept: st, Approvals: ca}
	return srv, st, ca
}

func TestV2InterceptRulesCRUD(t *testing.T) {
	srv, _, _ := newApprovalsServer(t, time.Minute)

	// create
	res, out := v2Request(t, srv, http.MethodPost, "/api/v2/intercept/rules",
		map[string]string{"kind": "argv", "pattern": `["nmap"]`, "action": "ask"})
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("create = %d (%v)", res.StatusCode, out)
	}
	id, _ := out["id"].(string)
	if id == "" {
		t.Fatalf("no rule id: %v", out)
	}

	// list (bare array)
	var rules []storage.InterceptRule
	if code := v2List(t, srv, "/api/v2/intercept/rules", &rules); code != http.StatusOK {
		t.Fatalf("list = %d", code)
	}
	if len(rules) != 1 || rules[0].ID != id {
		t.Fatalf("list = %+v", rules)
	}

	// argv validation: compound garbage and >8 tokens are refused
	for _, bad := range []string{`not json`, `[]`, `["a","b","c","d","e","f","g","h","i"]`} {
		res, _ = v2Request(t, srv, http.MethodPost, "/api/v2/intercept/rules",
			map[string]string{"kind": "argv", "pattern": bad, "action": "deny"})
		if res.StatusCode != http.StatusBadRequest {
			t.Errorf("argv pattern %q accepted (%d)", bad, res.StatusCode)
		}
	}
	// unknown kind / action refused
	res, _ = v2Request(t, srv, http.MethodPost, "/api/v2/intercept/rules",
		map[string]string{"kind": "fuzzy", "pattern": "x", "action": "deny"})
	if res.StatusCode != http.StatusBadRequest {
		t.Errorf("unknown kind accepted (%d)", res.StatusCode)
	}
	res, _ = v2Request(t, srv, http.MethodPost, "/api/v2/intercept/rules",
		map[string]string{"kind": "string", "pattern": "x", "action": "maybe"})
	if res.StatusCode != http.StatusBadRequest {
		t.Errorf("unknown action accepted (%d)", res.StatusCode)
	}

	// update (disable)
	res, _ = v2Request(t, srv, http.MethodPatch, "/api/v2/intercept/rules/"+id,
		map[string]any{"kind": "argv", "pattern": `["nmap"]`, "action": "ask", "enabled": false})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("update = %d", res.StatusCode)
	}
	// update missing
	res, _ = v2Request(t, srv, http.MethodPatch, "/api/v2/intercept/rules/nope",
		map[string]any{"kind": "string", "pattern": "x", "action": "deny"})
	if res.StatusCode != http.StatusNotFound {
		t.Errorf("update missing = %d, want 404", res.StatusCode)
	}

	// delete + delete again
	res, _ = v2Request(t, srv, http.MethodDelete, "/api/v2/intercept/rules/"+id, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("delete = %d", res.StatusCode)
	}
	res, _ = v2Request(t, srv, http.MethodDelete, "/api/v2/intercept/rules/"+id, nil)
	if res.StatusCode != http.StatusNotFound {
		t.Errorf("delete again = %d, want 404", res.StatusCode)
	}
}

func TestV2ApprovalDecideFlow(t *testing.T) {
	srv, st, _ := newApprovalsServer(t, time.Minute)

	// seed one pending ask
	if err := st.InsertPending(context.Background(), &storage.PendingApproval{
		Tool: "bash", Reason: "argv match: rm", Rendered: "bash rm -rf /tmp/x",
	}); err != nil {
		t.Fatal(err)
	}
	pending, err := st.ListPending(context.Background(), "pending", 10)
	if err != nil || len(pending) != 1 {
		t.Fatalf("seed: %v (%d rows)", err, len(pending))
	}
	id := pending[0].ID

	// queue shows it (bare array)
	var queue []storage.PendingApproval
	if code := v2List(t, srv, "/api/v2/approvals?state=pending", &queue); code != http.StatusOK {
		t.Fatalf("queue = %d", code)
	}
	if len(queue) != 1 || queue[0].ID != id {
		t.Fatalf("queue = %+v", queue)
	}

	// decide
	res, out := v2Request(t, srv, http.MethodPost, "/api/v2/approvals/"+id+"/decide",
		map[string]bool{"approve": false})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("decide = %d (%v)", res.StatusCode, out)
	}
	// attribution recorded
	decided, _ := st.ListPending(context.Background(), "denied", 10)
	if len(decided) != 1 || decided[0].DecidedBy != "operator" {
		t.Fatalf("attribution missing: %+v", decided)
	}

	// double decide → 409; missing → 404
	res, _ = v2Request(t, srv, http.MethodPost, "/api/v2/approvals/"+id+"/decide",
		map[string]bool{"approve": true})
	if res.StatusCode != http.StatusConflict {
		t.Errorf("double decide = %d, want 409", res.StatusCode)
	}
	res, _ = v2Request(t, srv, http.MethodPost, "/api/v2/approvals/missing/decide",
		map[string]bool{"approve": true})
	if res.StatusCode != http.StatusNotFound {
		t.Errorf("decide missing = %d, want 404", res.StatusCode)
	}
}

func TestV2DenylistRoute(t *testing.T) {
	srv, _, _ := newApprovalsServer(t, time.Minute)
	var got []policy.Rule
	if code := v2List(t, srv, "/api/v2/intercept/denylist", &got); code != http.StatusOK {
		t.Fatalf("denylist = %d", code)
	}
	if len(got) == 0 {
		t.Fatal("denylist empty")
	}
	for _, r := range got {
		if r.Action != policy.ActionDeny {
			t.Fatalf("denylist carries %q: %+v", r.Action, r)
		}
	}
}

func TestV2ApprovalsUnavailableWithoutPostgres(t *testing.T) {
	srv := New(nil, "") // no V2 wired
	res, _ := v2Request(t, srv, http.MethodGet, "/api/v2/intercept/rules", nil)
	if res.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("rules without PG = %d, want 503", res.StatusCode)
	}
	res, _ = v2Request(t, srv, http.MethodGet, "/api/v2/approvals", nil)
	if res.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("approvals without PG = %d, want 503", res.StatusCode)
	}
}

func TestV2DecideWakesBlockedPipelineCall(t *testing.T) {
	// The full console path: a pipeline ask blocks; the decide route wakes it.
	srv, st, ca := newApprovalsServer(t, 10*time.Second)

	sb := &blockingStub{}
	pipe, err := policy.New(policy.Options{
		Rules: policy.NewRules([]policy.Rule{
			{ID: "r1", Kind: policy.RuleString, Pattern: "danger", Action: policy.ActionAsk},
		}, nil),
		Approvals: ca,
		Sandbox:   sb,
		Boundary:  policy.NewBoundary(),
	})
	if err != nil {
		t.Fatal(err)
	}

	resCh := make(chan string, 1)
	go func() {
		res, _ := pipe.Execute(context.Background(), &policy.Request{
			TaskID: "t1", Call: &policy.Call{Tool: "bash", Command: []string{"danger"}},
		})
		if res.DeclinedBy != "" {
			resCh <- "declined:" + res.DeclinedBy
		} else {
			resCh <- "ran"
		}
	}()

	// wait for the pending row, then approve through the route
	var id string
	deadline := time.Now().Add(5 * time.Second)
	for id == "" && time.Now().Before(deadline) {
		if rows, _ := st.ListPending(context.Background(), "pending", 1); len(rows) == 1 {
			id = rows[0].ID
		} else {
			time.Sleep(20 * time.Millisecond)
		}
	}
	if id == "" {
		t.Fatal("no pending row appeared")
	}
	res, out := v2Request(t, srv, http.MethodPost, "/api/v2/approvals/"+id+"/decide",
		map[string]bool{"approve": true})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("decide = %d (%v)", res.StatusCode, out)
	}
	select {
	case got := <-resCh:
		if got != "ran" {
			t.Fatalf("approved call did not run: %s", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("decide never woke the blocked call")
	}
}

// blockingStub is a SandboxRunner stand-in for the pipeline in the web test.
type blockingStub struct{}

func (b *blockingStub) Exec(ctx context.Context, req *policy.Request) (*policy.ExecOutcome, error) {
	return &policy.ExecOutcome{Output: []byte("ran")}, nil
}
