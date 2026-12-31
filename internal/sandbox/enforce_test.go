package sandbox

// EnforceEgress posture tests: the boundary now FAILS CLOSED by default -
// a sidecar that cannot start must stop the run, not silently hand the
// worker the open bridge. The downgrade exists only when the operator
// names it (ZERQON_EGRESS_ENFORCE=open).

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/BakitGumana/zerqon/internal/egress"
	"github.com/BakitGumana/zerqon/internal/policy"
)

// okEgressCLI answers every docker call successfully, returning parseable
// empty IPAM JSON for network inspections.
type okEgressCLI struct{}

func (okEgressCLI) Output(_ context.Context, args ...string) ([]byte, error) {
	for _, a := range args {
		if a == "{{json .IPAM.Config}}" {
			return []byte(`[]`), nil
		}
	}
	return []byte("ok"), nil
}

// fakeEgressManager builds a manager whose sidecar "starts" without a daemon.
func fakeEgressManager(t *testing.T) *egress.Manager {
	t.Helper()
	m := egress.NewManager()
	m.Runner = okEgressCLI{}
	m.AuditFn = func(string) (string, error) {
		return filepath.Join(t.TempDir(), "egress.jsonl"), nil
	}
	return m
}

// failingRunner is a CLIRunner whose every docker call fails: the manager
// cannot create the network, cannot start the sidecar, nothing.
type failingRunner struct{}

func (failingRunner) Output(context.Context, ...string) ([]byte, error) {
	return nil, errors.New("docker: daemon unreachable")
}

func TestEnforceEgressFailsClosedByDefault(t *testing.T) {
	m := egress.NewManager()
	m.Runner = failingRunner{}
	r := &PolicyRunner{Backend: &fakeExecBackend{}, Net: NetAllowlist,
		NewEgressManager: func() *egress.Manager { return m }}
	err := r.EnforceEgress(context.Background(), "task-fc", []string{"example.com"})
	if err == nil || !strings.Contains(err.Error(), "fail-closed") {
		t.Fatalf("boundary failure must fail the run closed, got: %v", err)
	}
	if r.Net != NetAllowlist {
		t.Fatalf("posture silently downgraded to %s - the downgrade must be opt-in", r.Net)
	}
}

func TestEnforceEgressDowngradeRequiresExplicitOpen(t *testing.T) {
	t.Setenv("ZERQON_EGRESS_ENFORCE", "open")
	var warnings []string
	m := egress.NewManager()
	m.Runner = failingRunner{}
	r := &PolicyRunner{Backend: &fakeExecBackend{}, Net: NetAllowlist,
		NewEgressManager: func() *egress.Manager { return m },
		Warn:             func(msg string) { warnings = append(warnings, msg) }}
	if err := r.EnforceEgress(context.Background(), "task-open", []string{"example.com"}); err != nil {
		t.Fatalf("explicit open downgrade must succeed, got: %v", err)
	}
	if r.Net != NetOpen {
		t.Fatalf("posture = %s, want open", r.Net)
	}
	if len(warnings) == 0 || !strings.Contains(strings.Join(warnings, "\n"), "OPEN BRIDGE") {
		t.Fatalf("downgrade must be loud: %v", warnings)
	}
}

func TestEnforceEgressWiresSocksLeg(t *testing.T) {
	r := &PolicyRunner{Backend: &fakeExecBackend{}, Net: NetAllowlist,
		NewEgressManager: func() *egress.Manager { return fakeEgressManager(t) }}
	if err := r.EnforceEgress(context.Background(), "task-socks", []string{"example.com"}); err != nil {
		t.Fatalf("enforce failed: %v", err)
	}
	if r.SocksAddr == "" || !strings.HasPrefix(r.SocksAddr, "socks5://") {
		t.Fatalf("SocksAddr not wired: %q", r.SocksAddr)
	}
	// Tear the boundary down through the owning manager so the audit file
	// is released before the test's TempDir cleanup.
	r.CloseEgress()
}

func TestWorkerSpecCarriesSocksProxy(t *testing.T) {
	r := &PolicyRunner{Backend: &fakeExecBackend{}, Image: "i", TaskRoot: t.TempDir(),
		Net: NetAllowlist, ProxyAddr: "http://p:8790", SocksAddr: "socks5://p:8791",
		Network: "zerqon-task-x"}
	_, err := r.Exec(context.Background(), &policy.Request{
		TaskID: "t", Call: &policy.Call{Tool: "bash", Command: []string{"curl", "https://example.com"}},
	})
	if err != nil {
		t.Fatalf("exec refused: %v", err)
	}
}

func TestWorkerResourceLimitsFromEnv(t *testing.T) {
	cases := []struct {
		env, want string
	}{
		{"", "2g"},       // default
		{"2g", "2g"},     // explicit default
		{"512m", "512m"}, // floor exactly
		{"100m", "512m"}, // clamped up to the floor
		{"64g", "32g"},   // clamped down to the ceiling
		{"junk", "2g"},   // junk keeps the default
		{"1.5g", "1.5g"},
	}
	for _, tc := range cases {
		t.Setenv("ZERQON_WORKER_MEMORY", tc.env)
		if got := WorkerMemoryFromEnv(); got != tc.want {
			t.Errorf("WorkerMemoryFromEnv(%q) = %q, want %q", tc.env, got, tc.want)
		}
	}
	cpuCases := []struct {
		env, want string
	}{
		{"", "2"}, {"1.5", "1.5"}, {"4", "4"}, {"abc", "2"}, {"0", "2"}, {"-1", "2"}, {"100", "64"},
	}
	for _, tc := range cpuCases {
		t.Setenv("ZERQON_WORKER_CPUS", tc.env)
		if got := WorkerCPUsFromEnv(); got != tc.want {
			t.Errorf("WorkerCPUsFromEnv(%q) = %q, want %q", tc.env, got, tc.want)
		}
	}
}

func TestRunArgsCarryMemoryCpusAndSocks(t *testing.T) {
	d := &Docker{Memory: "2g", CPUs: "2"}
	spec := &Spec{
		TaskID: "task-1", Image: "zerqon-worker:dev",
		Argv: []string{"nmap", "-sT", "example.com"},
		Net:  NetAllowlist, Network: "zerqon-task-task1",
		ProxyAddr:  "http://zerqon-egress-task1:8790",
		SocksProxy: "socks5://zerqon-egress-task1:8791",
	}
	joined := strings.Join(d.runArgs(spec, spec.Image), " ")
	for _, want := range []string{
		"--memory 2g",
		"--cpus 2",
		"-e ALL_PROXY=socks5://zerqon-egress-task1:8791",
		"-e HTTP_PROXY=http://zerqon-egress-task1:8790",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("runArgs missing %q:\n%s", want, joined)
		}
	}
	// Without the SOCKS leg the env stays untouched (older wired callers).
	spec2 := &Spec{TaskID: "task-1", Image: "i", Argv: []string{"x"},
		Net: NetAllowlist, Network: "n", ProxyAddr: "http://p:8790"}
	if strings.Contains(strings.Join(d.runArgs(spec2, "i"), " "), "ALL_PROXY") {
		t.Fatal("ALL_PROXY must not appear when no SOCKS leg is wired")
	}
}

func TestExecContainerNameIsSweepable(t *testing.T) {
	name := execContainerName(&Spec{TaskID: "task-1"})
	if !strings.HasPrefix(name, "zerqon-exec-") {
		t.Fatalf("name %q lacks the exec prefix the stale sweep filters on", name)
	}
	if !strings.Contains(name, "task1") {
		t.Fatalf("name %q lacks the task identity", name)
	}
	other := execContainerName(&Spec{TaskID: "task-1"})
	if name == other {
		t.Fatal("two execs of one task must not collide on the container name")
	}
}

// B10 regression: the mount boundary. A TaskID with path structure
// ("../../etc", "a/b", "a..b") used to flow into filepath.Join and would
// bind-mount an arbitrary host directory into the worker - callers
// sanitize, but the boundary itself did not. The boundary rejects, it
// never rewrites (a rewritten id would mount a DIFFERENT directory than
// the caller recorded).
func TestPolicyRunnerRejectsPathStructuredTaskID(t *testing.T) {
	t.Setenv("ZERQON_SANDBOX", "off")
	off, _ := NewOff()
	r := &PolicyRunner{Backend: off, TaskRoot: t.TempDir()}
	for _, id := range []string{"../../etc", "a/b", "a..b", "a\\b", "..", "x y", "id;ls"} {
		req := &policy.Request{TaskID: id, IntentID: "i1",
			Call: &policy.Call{Tool: "bash", Command: []string{"echo", "hi"}}}
		_, err := r.Exec(context.Background(), req)
		if err == nil || !strings.Contains(err.Error(), "task id") {
			t.Errorf("task id %q must be rejected at the boundary, got: %v", id, err)
		}
	}
	// Bare ids pass the grammar (the run then fails honestly elsewhere -
	// the off backend still executes, so just check no id error).
	req := policyRequest("bash", "http://x")
	req.TaskID = "bench-v2-det-case_1"
	if _, err := r.Exec(context.Background(), req); err != nil && strings.Contains(err.Error(), "task id") {
		t.Fatalf("bare id must pass the grammar: %v", err)
	}
}

// recordBackend captures the spec a runner hands to its backend.
type recordBackend struct{ spec *Spec }

func (b *recordBackend) Name() string               { return "record" }
func (b *recordBackend) Ping(context.Context) error { return nil }
func (b *recordBackend) Exec(_ context.Context, s *Spec) (*Result, error) {
	b.spec = s
	return &Result{}, nil
}

// Console chat sends no TaskID: ScratchID names its mount, and without one
// the empty id is still refused.
func TestPolicyRunnerScratchIDForTasklessRequests(t *testing.T) {
	req := &policy.Request{Call: &policy.Call{Tool: "bash", Command: []string{"echo", "hi"}}}
	b := &recordBackend{}
	r := &PolicyRunner{Backend: b, TaskRoot: t.TempDir(), Net: NetOpen, imgKnown: true}
	if _, err := r.Exec(context.Background(), req); err == nil || !strings.Contains(err.Error(), "empty task id") {
		t.Fatalf("no TaskID and no ScratchID must be refused, got %v", err)
	}
	r.ScratchID = "../escape"
	if _, err := r.Exec(context.Background(), req); err == nil {
		t.Fatal("ScratchID must pass the same grammar")
	}
	r.ScratchID = "chat-1"
	if _, err := r.Exec(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	if b.spec == nil || b.spec.TaskID != "chat-1" || !strings.HasSuffix(b.spec.Mounts[0].Host, "/chat-1") {
		t.Fatalf("scratch id must name the mount: %+v", b.spec)
	}
}
