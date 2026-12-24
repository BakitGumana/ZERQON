package agent

// Force-a-tool-turn gate (D of the chat reliability plan): the operator
// asked for an action ("extract the data", "do it") and the model answered
// without making a single tool attempt - usually by re-narrating an old
// finding. One nudge per pass (up to two), then the answer passes: the gate
// teaches, it does not deadlock.
//
// Deliberately quiet when the model TRIED anything: a dispatch that failed,
// a malformed call, an announcement nudge, an environment failure or an
// earlier fabrication nudge all mean the model is already being steered by
// another mechanism - piling a second demand ("call a tool") onto a model
// whose tools are dead would contradict the honesty instructions ("answer
// with what you have").

import "regexp"

// actionRequestRe matches operator messages that DEMAND new evidence from
// the target, as opposed to questions answerable from grounding ("tell me
// about this finding", "where is the panel?").
var actionRequestRe = regexp.MustCompile(
	`(?i)^\s*(?:operator:?\s*)?(?:can you |please |now )*(extract|fetch|find|call|probe|dump|enumerate|test|scan|try|hit|request|pull|query|automate|do it|run|use|check|confirm|verify|attack|exploit|get)\b`)

// actionRequest reports whether the operator message demands action.
func actionRequest(msg string) bool {
	return actionRequestRe.MatchString(msg)
}

// actionLazy reports whether an action request went unanswered: the model
// made no tool attempt of any kind this run, and no other gate has already
// nudged it (an answer-gate nudge means the model was told to ground its
// answer - piling "call a tool" on top would contradict that).
func actionLazy(userMsg string, toolTurns, malformed, announce, envFails, fabrications, answerNudges int) bool {
	return actionRequest(userMsg) &&
		toolTurns == 0 && malformed == 0 && announce == 0 && envFails == 0 &&
		fabrications == 0 && answerNudges == 0
}
