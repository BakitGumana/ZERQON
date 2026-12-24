package agent

// Environment-failure classification (A+B of the chat reliability plan): a
// tool result whose exit came from the EXECUTION LAYER rather than the
// target is not evidence. Docker reports its own failures with exit code
// 125 and a signature line on stderr; the old behavior fed that text to the
// model as if it were a tool result, marked the call as "already ran", and
// let the repeat guard suppress every retry - starving the session of real
// results until a weak model started inventing them.
//
// What this is NOT: a way to hide genuine tool failures. A command that ran
// inside the sandbox and exited non-zero IS a result (the target or the
// command decided it); only the docker/sandbox layer's own failures are
// classified here.

import (
	"fmt"
	"strings"

	"github.com/IloveSinigang666/zerqon/internal/policy"
)

// envSignatures are the docker/egress layer's own failure lines. Matched
// case-insensitively against the result output; exit code 125 is docker
// CLI's "the run itself failed" code.
var envSignatures = []string{
	"unable to find image",
	"cannot connect to the docker daemon",
	"error response from daemon",
	"error during connect",
	"no such image",
	"create internal network",
	"egress:",
	"docker: invalid reference format",
	"docker: error response",
}

// EnvironmentFailure reports why a result is an execution-layer failure
// rather than tool output: "" means it is a real result. The reason is the
// first informative line of the layer's own output, clipped for a
// transcript line.
func EnvironmentFailure(res *policy.Result) string {
	if res == nil || res.ExitCode != 125 {
		return ""
	}
	hay := strings.ToLower(res.Summary + "\n" + string(res.Output))
	for _, sig := range envSignatures {
		if strings.Contains(hay, sig) {
			line := firstInformativeLine(string(res.Output), sig)
			return fmt.Sprintf("(docker exit 125: %s)", line)
		}
	}
	return ""
}

// firstInformativeLine pulls the most informative line around the matched
// signature so the model sees the actual docker reason ("Unable to find
// image 'zerqon-sandbox:latest'..."), clipped to one transcript line.
func firstInformativeLine(out, sigLower string) string {
	sig := strings.TrimSpace(sigLower)
	lines := strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n")
	for i, l := range lines {
		if strings.Contains(strings.ToLower(l), sig) {
			// Docker usually puts the actionable detail on the same or the
			// next line ("docker: Error response from daemon: pull access
			// denied...").
			for _, cand := range []string{l, nextNonEmpty(lines[i+1:])} {
				if s := strings.TrimSpace(cand); s != "" {
					return clip(s, 200)
				}
			}
		}
	}
	return clip(strings.TrimSpace(out), 200)
}

func nextNonEmpty(lines []string) string {
	for _, l := range lines {
		if strings.TrimSpace(l) != "" {
			return l
		}
	}
	return ""
}

// envFailureNotice builds the transcript message for an environment
// failure: the first one per tool carries the full unavailability notice
// with the layer's own reason; later ones a one-line refusal (the model
// was already told, and re-explaining spends its window).
func envFailureNotice(tool string, seen map[string]int, reason string) string {
	if seen[tool] == 0 {
		return fmt.Sprintf("%s is unavailable in this deployment %s. Do not call %s again this session: the failure is in the execution environment, not in your arguments, and retrying cannot change it. Continue the objective with other tools (for example http), and report plainly that %s could not run.",
			tool, reason, tool, tool)
	}
	return fmt.Sprintf("%s remains unavailable in this deployment (see the earlier environment error). Do not call it again; continue with other tools or answer with the evidence you have, saying plainly that %s could not run.",
		tool, tool)
}
