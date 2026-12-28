package tools

// wait_for_lease tests: bounded, sleep-free waiting on the per-host mutation
// lease. The lock stays code-enforced; the tool only reports and waits.

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/graph"
)

func leaseEnv(t *testing.T) (*Env, *graph.Service) {
	t.Helper()
	g := graph.New(graph.NewMemoryStore())
	return &Env{TaskID: "camp-lease", Graph: g}, g
}

func TestWaitForLeaseReturnsFreeImmediately(t *testing.T) {
	env, _ := leaseEnv(t)
	tl := &waitForLeaseTool{}
	start := time.Now()
	res, err := tl.Run(context.Background(), env, json.RawMessage(`{"host":"https://app.example/login","max_wait_s":5}`))
	if err != nil {
		t.Fatal(err)
	}
	if time.Since(start) > 3*time.Second {
		t.Fatalf("a free host must return immediately (took %s)", time.Since(start))
	}
	if !strings.Contains(res.Summary, "free") {
		t.Fatalf("summary: %q", res.Summary)
	}
}

func TestWaitForLeaseWaitsThenTimesOut(t *testing.T) {
	env, g := leaseEnv(t)
	// A live lease on the host (expires in 30s - beyond the wait cap we set).
	now := time.Now().UTC()
	if _, err := g.AcquireMutationLease(context.Background(), &core.MutationLease{
		TaskID: "camp-lease", Host: "app.example", IntentID: "i-other", Owner: "worker-1",
		Acquired: now, Expires: now.Add(30 * time.Second),
	}); err != nil {
		t.Fatal(err)
	}

	tl := &waitForLeaseTool{}
	start := time.Now()
	res, err := tl.Run(context.Background(), env, json.RawMessage(`{"host":"app.example","max_wait_s":5}`))
	if err != nil {
		t.Fatal(err)
	}
	elapsed := time.Since(start)
	if elapsed < 4*time.Second || elapsed > 8*time.Second {
		t.Fatalf("the wait must honor max_wait_s (took %s)", elapsed)
	}
	if !strings.Contains(res.Summary, "still leased") || !strings.Contains(res.Summary, "worker-1") {
		t.Fatalf("summary: %q", res.Summary)
	}
}

func TestWaitForLeaseFreesWhenReleased(t *testing.T) {
	env, g := leaseEnv(t)
	now := time.Now().UTC()
	if _, err := g.AcquireMutationLease(context.Background(), &core.MutationLease{
		TaskID: "camp-lease", Host: "api.example", IntentID: "i-holder", Owner: "worker-2",
		Acquired: now, Expires: now.Add(3 * time.Second), // short: frees mid-wait
	}); err != nil {
		t.Fatal(err)
	}

	tl := &waitForLeaseTool{}
	res, err := tl.Run(context.Background(), env, json.RawMessage(`{"host":"api.example","max_wait_s":20}`))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res.Summary, "free") {
		t.Fatalf("summary: %q", res.Summary)
	}
}

func TestWaitForLeaseGuardsJunk(t *testing.T) {
	env, _ := leaseEnv(t)
	tl := &waitForLeaseTool{}
	if _, err := tl.Run(context.Background(), env, json.RawMessage(`{}`)); err == nil {
		t.Fatal("no host must be refused")
	}
	bare := &waitForLeaseTool{}
	if _, err := bare.Run(context.Background(), &Env{TaskID: "camp-lease"}, json.RawMessage(`{"host":"x"}`)); err == nil {
		t.Fatal("no graph wired must be refused")
	}
}
