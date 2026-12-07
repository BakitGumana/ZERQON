package policy

// G1.1 tests: ConsoleApprovals against the pipeline. The money path — an ask
// rule blocks a tool call until the console's operator decides, and the
// decision attributes — is the invariant-6 approval leg.

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeSink is the in-memory PendingSink; Insert/Settle are safe from
// different goroutines (the pipeline blocks in one, the "console" settles
// from another).
type fakeSink struct {
	mu   sync.Mutex
	rows map[string]*PendingRecord
	byID map[string]string // id → state
}

func newFakeSink() *fakeSink {
	return &fakeSink{rows: map[string]*PendingRecord{}, byID: map[string]string{}}
}

func (f *fakeSink) Insert(_ context.Context, p *PendingRecord) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	id := time.Now().Format("150405.000000000")
	f.rows[id] = p
	f.byID[id] = "pending"
	return id, nil
}

func (f *fakeSink) Settle(_ context.Context, id, state, _ string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.byID[id] != "pending" {
		return false, nil
	}
	f.byID[id] = state
	return true, nil
}

func (f *fakeSink) state(id string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.byID[id]
}

func (f *fakeSink) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.rows)
}

func askPipeline(t *testing.T, sink PendingSink, timeout time.Duration) (*Pipeline, *fakeSandbox) {
	t.Helper()
	sb := &fakeSandbox{out: []byte("ran")}
	pipe, err := New(Options{
		TargetHost: "example.com",
		Rules:      NewRules([]Rule{{ID: "r1", Kind: RuleString, Pattern: "danger", Action: ActionAsk}}, nil),
		Approvals:  NewConsoleApprovals(sink, timeout),
		Sandbox:    sb,
		Boundary:   NewBoundary(),
	})
	if err != nil {
		t.Fatal(err)
	}
	return pipe, sb
}

func TestAskBlocksUntilOperatorApproves(t *testing.T) {
	sink := newFakeSink()
	pipe, _ := askPipeline(t, sink, time.Minute)

	done := make(chan *Result, 1)
	go func() {
		res, _ := pipe.Execute(context.Background(), &Request{
			TaskID: "t1",
			Call:   &Call{Tool: "bash", Command: []string{"danger", "--deep"}},
		})
		done <- res
	}()

	// The call must be blocked while pending: give the goroutine a moment and
	// confirm nothing came back.
	select {
	case res := <-done:
		t.Fatalf("call ran without a decision: %+v", res)
	case <-time.After(100 * time.Millisecond):
	}

	// Find the pending row and approve it through the console seam.
	if sink.count() != 1 {
		t.Fatalf("pending rows = %d, want 1", sink.count())
	}
	var id string
	sink.mu.Lock()
	for k := range sink.byID {
		id = k
	}
	sink.mu.Unlock()
	ca := pipe.approvals.(*ConsoleApprovals) //nolint:forcetypeassert // wired above
	if ok, err := ca.Decide(context.Background(), id, true, "operator"); err != nil || !ok {
		t.Fatalf("Decide: ok=%v err=%v", ok, err)
	}

	select {
	case res := <-done:
		if res.DeclinedBy != "" {
			t.Fatalf("approved call declined by %q (%s)", res.DeclinedBy, res.Reason)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("approval never woke the blocked call")
	}
	if got := sink.state(id); got != "approved" {
		t.Errorf("pending row state = %q, want approved", got)
	}
}

func TestAskDenyDeclinesWithAttribution(t *testing.T) {
	sink := newFakeSink()
	pipe, _ := askPipeline(t, sink, time.Minute)
	ca := pipe.approvals.(*ConsoleApprovals) //nolint:forcetypeassert // wired above

	resCh := make(chan *Result, 1)
	go func() {
		res, _ := pipe.Execute(context.Background(), &Request{
			TaskID: "t1", Call: &Call{Tool: "bash", Command: []string{"danger"}},
		})
		resCh <- res
	}()
	time.Sleep(50 * time.Millisecond)
	sink.mu.Lock()
	var id string
	for k := range sink.byID {
		id = k
	}
	sink.mu.Unlock()
	if _, err := ca.Decide(context.Background(), id, false, "operator"); err != nil {
		t.Fatal(err)
	}
	select {
	case res := <-resCh:
		if res.DeclinedBy != "operator-denied" {
			t.Errorf("DeclinedBy = %q, want operator-denied", res.DeclinedBy)
		}
		if !strings.Contains(res.Reason, "approval denied") {
			t.Errorf("Reason = %q", res.Reason)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("denial never woke the blocked call")
	}
}

func TestAskTimeoutDeclinesDenyClosed(t *testing.T) {
	sink := newFakeSink()
	pipe, _ := askPipeline(t, sink, 30*time.Millisecond)
	res, err := pipe.Execute(context.Background(), &Request{
		TaskID: "t1", Call: &Call{Tool: "bash", Command: []string{"danger"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.DeclinedBy != "timeout" {
		t.Errorf("DeclinedBy = %q, want timeout", res.DeclinedBy)
	}
	if got := sink.state(sink.anyID()); got != "expired" {
		t.Errorf("row state = %q, want expired", got)
	}
}

func TestNoQueueDenyClosed(t *testing.T) {
	ca := NewConsoleApprovals(nil, time.Minute)
	approved, by, err := ca.Request(context.Background(), &ApprovalRequest{Tool: "bash"})
	if approved || err == nil || !errors.Is(err, ErrQueueUnavailable) {
		t.Errorf("no queue: approved=%v by=%q err=%v", approved, by, err)
	}
	if by != "default-deny" {
		t.Errorf("by = %q, want default-deny", by)
	}
}

func TestDecideIdempotentAndMissing(t *testing.T) {
	sink := newFakeSink()
	ca := NewConsoleApprovals(sink, time.Minute)
	id, err := sink.Insert(context.Background(), &PendingRecord{Tool: "bash"})
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := ca.Decide(context.Background(), id, true, ""); err != nil || !ok {
		t.Fatalf("first decide: ok=%v err=%v", ok, err)
	}
	if ok, _ := ca.Decide(context.Background(), id, true, ""); ok {
		t.Error("second decide on settled row returned true")
	}
	if ok, _ := ca.Decide(context.Background(), "missing", true, ""); ok {
		t.Error("decide on missing row returned true")
	}
}

func TestCancelSettlesRow(t *testing.T) {
	sink := newFakeSink()
	pipe, _ := askPipeline(t, sink, time.Minute)
	ctx, cancel := context.WithCancel(context.Background())
	resCh := make(chan *Result, 1)
	go func() {
		res, _ := pipe.Execute(ctx, &Request{
			TaskID: "t1", Call: &Call{Tool: "bash", Command: []string{"danger"}},
		})
		resCh <- res
	}()
	time.Sleep(50 * time.Millisecond)
	cancel()
	select {
	case res := <-resCh:
		if res.DeclinedBy != "cancelled" {
			t.Errorf("DeclinedBy = %q, want cancelled", res.DeclinedBy)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("cancel never woke the blocked call")
	}
}

func (f *fakeSink) anyID() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	for k := range f.byID {
		return k
	}
	return ""
}
