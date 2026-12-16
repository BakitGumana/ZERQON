package agent

// Environment-failure classification (A+B): docker's own failures are not
// results — the model gets an unavailability notice instead of a fake tool
// output, the call is not marked as ran, and retries are refused without
// ever entering the repeat guard.

import (
	"strings"
	"testing"

	"github.com/IloveSinigang666/zerqon/internal/policy"
)

const dockerNoImage = "docker: Error response from daemon: pull access denied for zerqon-sandbox, repository does not exist or may require 'docker login'"

func TestEnvironmentFailureClassification(t *testing.T) {
	// Docker's own failure: exit 125 + signature.
	env := &policy.Result{ExitCode: 125, Output: []byte(dockerNoImage + "\n"), Summary: "exit status 125"}
	if reason := EnvironmentFailure(env); reason == "" || !strings.Contains(reason, "pull access denied") {
		t.Fatalf("docker failure not classified: %q", reason)
	}

	// A real command that failed inside the sandbox: exit 125 by coincidence
	// but no docker signature -> it IS a result.
	cmd := &policy.Result{ExitCode: 125, Output: []byte("mysqldump: got errno 125")}
	if reason := EnvironmentFailure(cmd); reason != "" {
		t.Fatalf("a real tool result was misclassified: %q", reason)
	}

	// Normal results are never environment failures.
	for _, res := range []*policy.Result{
		{ExitCode: 0, Output: []byte("200 OK")},
		{ExitCode: 1, Output: []byte("curl: (7) connection refused")},
		{ExitCode: -1, Output: []byte("sandbox: timed out after 30s")},
	} {
		if reason := EnvironmentFailure(res); reason != "" {
			t.Fatalf("exit %d misclassified: %q", res.ExitCode, reason)
		}
	}
}

func TestEnvFailureNoticeEscalatesOnce(t *testing.T) {
	seen := map[string]int{}
	first := envFailureNotice("bash", seen, "(docker exit 125: pull access denied)")
	seen["bash"]++
	again := envFailureNotice("bash", seen, "(docker exit 125: pull access denied)")

	for _, want := range []string{"bash is unavailable in this deployment", "pull access denied", "Do not call bash again"} {
		if !strings.Contains(first, want) {
			t.Fatalf("first notice missing %q: %s", want, first)
		}
	}
	if !strings.Contains(again, "remains unavailable") {
		t.Fatalf("repeat notice: %s", again)
	}
	if len(again) > len(first) {
		t.Fatal("the repeat notice must be shorter, not another lecture")
	}
}
