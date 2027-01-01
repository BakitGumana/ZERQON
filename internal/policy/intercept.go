package policy

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

// Intercept rules decide whether a tool call runs, needs a human, or is
// denied. Three kinds (plan section 5):
//
//	string - substring match on the rendered call
//	regex  - regexp match on the rendered call
//	argv   - a JSON array of 1–8 tokens; matches ONLY a single simple command
//	         whose parsed argv starts with the pattern, positionally. Flags
//	         after the prefix are irrelevant by construction; pipes, lists,
//	         redirections, prefix assignments, subshells, background jobs,
//	         wrapper programs and substitutions never match (compound-argv
//	         safety, inventory 69).
type RuleKind string

const (
	RuleString RuleKind = "string"
	RuleRegex  RuleKind = "regex"
	RuleArgv   RuleKind = "argv"
)

// RuleAction is what a matching rule does.
type RuleAction string

const (
	ActionAllow RuleAction = "allow"
	ActionDeny  RuleAction = "deny"
	ActionAsk   RuleAction = "ask"
)

// Rule is one interception rule.
type Rule struct {
	ID      string     `json:"id"`
	Kind    RuleKind   `json:"kind"`
	Pattern string     `json:"pattern"`
	Action  RuleAction `json:"action"`
}

// Call describes one tool invocation for the gate.
type Call struct {
	Tool    string          `json:"tool"`
	Args    json.RawMessage `json:"args,omitempty"`
	Command []string        `json:"command,omitempty"` // parsed argv for shell-ish tools
	URL     string          `json:"url,omitempty"`     // request target for http-ish tools
	// InProcess marks tools that are not process execution (HTTP, files):
	// they run through the pipeline's in-process runner instead of the
	// sandbox. Command-shaped calls ignore this and always hit the sandbox
	// (invariant 8).
	InProcess bool `json:"in_process,omitempty"`
	// Script is the body of a model-authored script this call executes. The
	// argv only names the file, so the rules classify the body as well.
	Script string `json:"script,omitempty"`
}

// Render is the text string/regex rules run against.
func (c *Call) Render() string {
	if len(c.Command) > 0 {
		return c.Tool + " " + strings.Join(c.Command, " ")
	}
	if c.URL != "" {
		return c.Tool + " " + c.URL
	}
	return c.Tool + " " + string(c.Args)
}

// Match is a rule hit.
type Match struct {
	RuleID string
	Action RuleAction
	Reason string
	// FromDenylist marks code-owned rules: turbo never overrides these
	// (inventory 68's force-deny extends to the override path).
	FromDenylist bool
}

// Rules evaluates an ordered rule set. First match wins; the denylist is
// checked first and always denies (inventory 68: an always-allow rule can
// never override it).
type Rules struct {
	list     []Rule
	denylist []Rule
}

// NewRules builds the evaluator. denylist entries use the same kinds but
// their action is forced to deny.
func NewRules(rules, denylist []Rule) *Rules {
	for i := range denylist {
		denylist[i].Action = ActionDeny
	}
	return &Rules{list: rules, denylist: denylist}
}

// Match returns the first matching rule, or nil. A call that executes a
// script is also classified by the commands in its body; the strictest
// outcome wins. An explicit allow for the call itself covers a script that
// merely cannot be read, but never an ask or deny rule hit inside it.
func (r *Rules) Match(call *Call) *Match {
	m := r.matchCall(call)
	body := call.Script
	if body == "" {
		// sh -c "..." is a script too, just one written into the argv.
		body = inlineScript(call.Command)
	}
	if body == "" {
		return m
	}
	inner := r.matchScript(call, body)
	if inner != nil && inner.RuleID == scriptOpaqueRule && m != nil {
		return m
	}
	return strictest(m, inner)
}

func (r *Rules) matchCall(call *Call) *Match {
	rendered := call.Render()
	for i := range r.denylist {
		if m := matchOne(&r.denylist[i], call, rendered); m != nil {
			m.FromDenylist = true
			return m
		}
	}
	for i := range r.list {
		if m := matchOne(&r.list[i], call, rendered); m != nil {
			return m
		}
	}
	return nil
}

func matchOne(rule *Rule, call *Call, rendered string) *Match {
	switch rule.Kind {
	case RuleString:
		if strings.Contains(strings.ToLower(rendered), strings.ToLower(rule.Pattern)) {
			return &Match{RuleID: rule.ID, Action: rule.Action, Reason: "string match: " + rule.Pattern}
		}
	case RuleRegex:
		re, err := regexp.Compile(rule.Pattern)
		if err != nil {
			return nil // an invalid rule never matches; config validation warns elsewhere
		}
		if re.MatchString(rendered) {
			return &Match{RuleID: rule.ID, Action: rule.Action, Reason: "regex match: " + rule.Pattern}
		}
	case RuleArgv:
		pattern, err := parseArgvPattern(rule.Pattern)
		if err != nil {
			return nil
		}
		if argvPrefixMatches(pattern, call.Command) {
			return &Match{RuleID: rule.ID, Action: rule.Action, Reason: "argv prefix: " + rule.Pattern}
		}
	}
	return nil
}

// parseArgvPattern decodes the rule's pattern: a JSON array of 1–8 tokens.
func parseArgvPattern(pattern string) ([]string, error) {
	var tokens []string
	if err := json.Unmarshal([]byte(pattern), &tokens); err != nil {
		return nil, fmt.Errorf("argv pattern must be a JSON array: %w", err)
	}
	if len(tokens) < 1 || len(tokens) > 8 {
		return nil, fmt.Errorf("argv pattern needs 1-8 tokens, got %d", len(tokens))
	}
	for _, t := range tokens {
		if strings.TrimSpace(t) == "" {
			return nil, fmt.Errorf("argv pattern tokens must be non-empty")
		}
	}
	return tokens, nil
}

// argvPrefixMatches implements the copied semantics: the call must be ONE
// simple command (no shell metacharacters anywhere) and its argv must begin
// with the pattern tokens, positionally.
func argvPrefixMatches(pattern []string, argv []string) bool {
	if len(argv) == 0 || len(argv) < len(pattern) {
		return false
	}
	if hasShellMetachar(argv) {
		return false
	}
	for i, want := range pattern {
		if argv[i] != want {
			return false
		}
	}
	return true
}

// hasShellMetachar reports whether the argv carries shell structure: pipes,
// lists, redirections, subshells, substitutions, background jobs, prefix
// assignments or newlines. Such calls never match an argv rule.
func hasShellMetachar(argv []string) bool {
	for i, tok := range argv {
		switch {
		case strings.ContainsAny(tok, "\n\r"):
			return true
		case tok == "|", tok == "||", tok == "&", tok == "&&", tok == ";", tok == ";;":
			return true
		case tok == ">", tok == ">>", tok == "<", tok == "<<", tok == "2>", tok == "&>":
			return true
		case tok == "(", tok == ")", tok == "{", tok == "}":
			return true
		case strings.HasPrefix(tok, "|"), strings.HasPrefix(tok, ";"),
			strings.HasPrefix(tok, "&"), strings.HasPrefix(tok, ">"), strings.HasPrefix(tok, "<"):
			return true
		case len(tok) > 1 && tok[0] >= '0' && tok[0] <= '9' && strings.ContainsAny(tok, "><"):
			// fd redirection written into ONE token: "2>&1", "1>/dev/null",
			// "0<&x". It starts with a digit, so none of the operator
			// prefixes above catch it - and a compound command must never
			// match an argv rule as if it were a plain command.
			return true
		case strings.Contains(tok, "$("), strings.Contains(tok, "${"), strings.Contains(tok, "`"):
			return true
		case i > 0 && isAssignment(tok):
			return true // prefix assignment: FOO=bar cmd
		}
	}
	return false
}

// isAssignment reports whether tok looks like NAME=value (a variable
// assignment prefix), which makes the whole call a compound shell command.
func isAssignment(tok string) bool {
	eq := strings.Index(tok, "=")
	if eq <= 0 {
		return false
	}
	name := tok[:eq]
	first := name[0]
	if first >= '0' && first <= '9' {
		return false
	}
	for _, r := range name {
		if !(r == '_' || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')) {
			return false
		}
	}
	return true
}
