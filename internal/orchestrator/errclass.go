package orchestrator

// Failure classification for intent outcomes. The exploiter completes a
// broken pass honestly ("exploiter error: ...") and the engine fails an
// intent on a worker error - but until now every failure looked the same to
// the planner and the operator: text. A docker daemon outage and a 403 are
// not the same kind of news, and only one of them can change by retrying.
//
// Classes:
//   - environment: the execution layer failed (docker daemon, sandbox,
//     egress boundary, runner). Retryable - the campaign did nothing wrong.
//     Mirrors the signature vocabulary of internal/agent (the chat tier's
//     classifier), widened to the runner/egress phrasing the campaign
//     pipeline produces.
//   - policy: a governance gate refused (deny rule, approval declined,
//     scope gate). Never retried - the refusal IS the decision.
//   - tool: the call was malformed or the tool is not available here.
//     Never retried by the engine - the planner chooses the next tool.
//   - target: the target (or the network to it) answered with failure.
//     Never retried by the engine - the planner re-aims instead.
//
// A classified failure is STAMPED into the intent's summary ("[environment]
// exploiter error: ..."), so the class survives into the queue, the traces,
// the case file and the journal without a schema change.

import (
	"strings"

	"github.com/BakitGumana/zerqon/internal/core"
)

// ErrClass is the failure class of an intent outcome. "" = not a failure.
type ErrClass string

const (
	ErrClassEnvironment ErrClass = "environment"
	ErrClassPolicy      ErrClass = "policy"
	ErrClassTool        ErrClass = "tool"
	ErrClassTarget      ErrClass = "target"
	// ErrClassProvider is the model/LLM layer failing its side of the
	// call: transport, timeout, rate limit, malformed reply. Distinct
	// from environment (the execution layer): a 429 from the model API is
	// absorbed by the profile chain's bounded failover, never a negative
	// security result, and never an environment-retryable execution fault.
	ErrClassProvider ErrClass = "provider"
)

// providerSignatures are the model client's own failure lines (transport,
// timeout, rate limit, malformed reply).
var providerSignatures = []string{
	"model unavailable after",
	"model call failed",
	"llm health",
	"rate limit",
	"status 429",
	"http 429",
	"model api",
	"context deadline exceeded",
	"malformed reply",
	"invalid model reply",
}

// envSignatures are the execution layer's own failure lines, matched
// case-insensitively. Same vocabulary as internal/agent's classifier (docker
// exit 125 family) plus the campaign pipeline's own layer errors.
var envSignatures = []string{
	"unable to find image",
	"cannot connect to the docker daemon",
	"error response from daemon",
	"error during connect",
	"no such image",
	"create internal network",
	"egress enforcement failed",
	"egress:",
	"docker: invalid reference format",
	"docker: error response",
	"docker exit 125",
	"exit status 125",
	"sandbox unavailable",
	"sandbox backend",
	"runner unreachable",
	"connection refused",
}

// policySignatures are governance refusals: the decision, not an accident.
var policySignatures = []string{
	"denied by policy",
	"deny rule",
	"declined by operator",
	"approval declined",
	"approval required",
	"out of scope",
	"scope gate",
	"not allowlisted",
	"not on the allowlist",
	"refused by the proxy",
	"interception",
}

// toolSignatures are malformed or unwired calls.
var toolSignatures = []string{
	"not wired",
	"unknown tool",
	"unexpected end of json",
	"invalid arguments",
	"invalid json",
	"malformed",
	"tool runner is not wired",
	"model or executor not wired",
}

// classifyFailure maps an intent's terminal state and summary onto a class.
// "" = the intent did not fail (or its failure carries no known signature).
// Only terminal failure shapes are classified: a failed state, or the
// exploiter worker's honest error completion ("exploiter error: ..."). A
// loop-guard dead end carries its own verdict ("dead end: ...") - the
// approach failed, not the toolchain, and stamping it would misread the
// journal (a dead end is never environment-retryable). A killed pass is the
// planner's own decision, not the target's answer.
func classifyFailure(state core.IntentState, summary string) ErrClass {
	if strings.HasPrefix(summary, "dead end:") || strings.HasPrefix(summary, killError) {
		return ""
	}
	if state != core.IntentFailed && !strings.HasPrefix(summary, "exploiter error:") {
		return ""
	}
	hay := strings.ToLower(summary)
	for _, sig := range envSignatures {
		if strings.Contains(hay, sig) {
			return ErrClassEnvironment
		}
	}
	// Provider signatures are checked BEFORE policy/tool: a model-API
	// failure line can also contain generic words, and the provider class
	// decides the recovery story (bounded provider-layer failover, never
	// an engine re-plan).
	for _, sig := range providerSignatures {
		if strings.Contains(hay, sig) {
			return ErrClassProvider
		}
	}
	for _, sig := range policySignatures {
		if strings.Contains(hay, sig) {
			return ErrClassPolicy
		}
	}
	for _, sig := range toolSignatures {
		if strings.Contains(hay, sig) {
			return ErrClassTool
		}
	}
	if state == core.IntentFailed {
		// A worker error with no known signature is still a failure worth
		// naming; "target" is the honest default (the campaign reached
		// something and it broke).
		return ErrClassTarget
	}
	return ""
}

// stampClass prefixes a failure summary with its class so the queue, the
// traces and the case file all carry the classification.
func stampClass(class ErrClass, summary string) string {
	if class == "" || summary == "" {
		return summary
	}
	return "[" + string(class) + "] " + summary
}

// retryBaseObjective strips the engine's own retry annotation, so a retried
// intent's failures accumulate under one retry key.
func retryBaseObjective(objective string) string {
	if i := strings.Index(objective, " (retry "); i >= 0 {
		return objective[:i]
	}
	return objective
}
