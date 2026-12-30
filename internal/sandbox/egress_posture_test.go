package sandbox

// A2 posture tests: the docker args carry the internal network + proxy env
// + task label, and the runner fails closed when the allowlist posture has
// no boundary wired.

import (
	"context"
	"strings"
	"testing"

	"github.com/IloveSinigang666/zerqon/internal/policy"
)

func TestDockerRunArgsEnforcedEgress(t *testing.T) {
	d := NewDocker()
	spec := &Spec{
		TaskID:    "task-1",
		Image:     "zerqon-worker:dev",
		Argv:      []string{"curl", "-s", "https://example.com"},
		Net:       NetAllowlist,
		Network:   "zerqon-task-task1",
		ProxyAddr: "http://zerqon-egress-task1:8790",
		Labels:    map[string]string{"zerqon.task": "task-1"},
	}
	args := d.runArgs(spec, spec.Image)
	joined := strings.Join(args, " ")
	for _, want := range []string{
		"--network zerqon-task-task1",
		"-e HTTP_PROXY=http://zerqon-egress-task1:8790",
		"-e HTTPS_PROXY=http://zerqon-egress-task1:8790",
		"NO_PROXY=localhost,127.0.0.1,zerqon-egress-task1:8790",
		"--label zerqon.task=task-1",
		"--cap-drop ALL",
		"--read-only",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("runArgs missing %q:\n%s", want, joined)
		}
	}
}

func TestDockerRunArgsNameNeverLeaksIntoArgv(t *testing.T) {
	d := NewDocker()
	spec := &Spec{
		TaskID: "task-1",
		Image:  "zerqon-worker:dev",
		Argv:   []string{"ffuf", "-u", "https://example.com/FUZZ", "-w", "/task/paths.txt"},
	}
	args := d.runArgsNamed(spec, spec.Image, "zerqon-exec-task1-1-1")
	img := -1
	name := -1
	for i, a := range args {
		if a == spec.Image {
			img = i
		}
		if a == "--name" {
			name = i
		}
	}
	if img < 0 || name < 0 {
		t.Fatalf("--name or image missing: %v", args)
	}
	if name > img {
		t.Fatalf("--name lands after the image and becomes tool argv: %v", args)
	}
	if name+2 >= len(args) || args[name+1] != "zerqon-exec-task1-1-1" {
		t.Fatalf("--name value malformed: %v", args)
	}
	tail := args[img+1:]
	if strings.Join(tail, " ") != strings.Join(spec.Argv, " ") {
		t.Fatalf("tool argv was altered: got %v want %v", tail, spec.Argv)
	}
	// The plain runArgs helper (tests) stays name-free.
	if strings.Join(d.runArgs(spec, spec.Image), " ") != strings.Join(args[:name], " ")+" "+strings.Join(args[name+2:], " ") {
		t.Fatalf("runArgs must match runArgsNamed without the --name pair")
	}
}

func TestDockerRunArgsNetNoneAndOpen(t *testing.T) {
	d := NewDocker()
	none := d.runArgs(&Spec{Net: NetNone, Argv: []string{"x"}, Image: "i", ProxyAddr: "http://p"}, "i")
	if !strings.Contains(strings.Join(none, " "), "--network none") {
		t.Fatalf("NetNone args: %v", none)
	}
	open := d.runArgs(&Spec{Net: NetOpen, Argv: []string{"x"}, Image: "i"}, "i")
	joined := strings.Join(open, " ")
	if strings.Contains(joined, "--network") || strings.Contains(joined, "HTTP_PROXY") {
		t.Fatalf("NetOpen must ride the bridge untouched: %s", joined)
	}
}

func TestPolicyRunnerFailsClosedWithoutBoundary(t *testing.T) {
	r := &PolicyRunner{Backend: NewDocker(), Image: "i", TaskRoot: t.TempDir(), Net: NetAllowlist}
	_, err := r.Exec(context.Background(), &policy.Request{
		TaskID: "t", Call: &policy.Call{Tool: "bash", Command: []string{"curl", "https://example.com"}},
	})
	if err == nil || !strings.Contains(err.Error(), "EnforceEgress") {
		t.Fatalf("allowlist posture without a boundary must fail closed, got: %v", err)
	}
}

func TestPolicyRunnerNetOpenNeedsNoBoundary(t *testing.T) {
	r := &PolicyRunner{Backend: &fakeExecBackend{}, Image: "i", TaskRoot: t.TempDir(), Net: NetOpen}
	out, err := r.Exec(context.Background(), &policy.Request{
		TaskID: "t", Call: &policy.Call{Tool: "bash", Command: []string{"curl", "https://example.com"}},
	})
	if err != nil {
		t.Fatalf("open posture refused: %v", err)
	}
	if out == nil {
		t.Fatal("nil outcome")
	}
}

// fakeExecBackend satisfies Backend without a daemon.
type fakeExecBackend struct{}

func (fakeExecBackend) Name() string { return "fake" }
func (fakeExecBackend) Ping(context.Context) error {
	return nil
}
func (fakeExecBackend) Exec(_ context.Context, spec *Spec) (*Result, error) {
	return &Result{Stdout: []byte("ok"), ExitCode: 0}, nil
}
