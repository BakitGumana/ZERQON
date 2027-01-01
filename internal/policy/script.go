package policy

// Script classification. A model-authored tool (make_tool) renders as
// "bash /task/scripts/mk_x.sh": the argv names neither the binaries inside
// nor anything else a rule could match, so an ask- or deny-ruled binary used
// to pass simply by living in a script. When a Call carries its Script, the
// rules run against every command in the body as well, and the strictest
// outcome wins.
//
// This is a static read of a dynamic language, so it errs towards matching:
// a ruled binary counts anywhere in a command (behind timeout, xargs, sudo or
// an absolute path), and a script whose commands cannot be read at all (eval,
// a variable as the command, piping into a shell) asks the operator.

import (
	"path"
	"strings"
)

// scriptOpaqueRule is the attribution of the ask raised for a script whose
// commands cannot be determined by reading it.
const scriptOpaqueRule = "script-opaque"

// scriptMaxDepth bounds the recursion into nested command strings.
const scriptMaxDepth = 4

// matchScript classifies a script body, or returns nil when no rule applies.
func (r *Rules) matchScript(call *Call, body string) *Match {
	cmds, opaque := scriptCommands(body, 0)
	var best *Match
	for _, argv := range cmds {
		if m := r.matchScriptCommand(call.Tool, argv); m != nil && strictness(m) > strictness(best) {
			best = m
		}
	}
	if opaque != "" && strictness(best) < strictness(&Match{Action: ActionAsk}) {
		best = &Match{RuleID: scriptOpaqueRule, Action: ActionAsk,
			Reason: "the script runs a command that cannot be read from its body (" + opaque + ")"}
	}
	return best
}

// matchScriptCommand applies the rule order (denylist first, then first
// match wins) to one command of the script.
func (r *Rules) matchScriptCommand(tool string, argv []string) *Match {
	sub := &Call{Tool: tool, Command: argv}
	rendered := sub.Render()
	for _, set := range []struct {
		rules []Rule
		deny  bool
	}{{r.denylist, true}, {r.list, false}} {
		for i := range set.rules {
			rule := &set.rules[i]
			var m *Match
			if rule.Kind == RuleArgv {
				m = matchScriptArgv(rule, argv)
			} else {
				m = matchOne(rule, sub, rendered)
			}
			if m != nil {
				m.FromDenylist = set.deny
				m.Reason += " (inside the script: " + clip(strings.Join(argv, " "), 120) + ")"
				return m
			}
		}
	}
	return nil
}

// matchScriptArgv matches an argv rule against a script command. Ask and
// deny patterns match at any position, so a wrapper cannot hide the binary.
// An allow pattern must match from the start: otherwise an allowed name
// passed as an argument would launder the command in front of it.
func matchScriptArgv(rule *Rule, argv []string) *Match {
	pattern, err := parseArgvPattern(rule.Pattern)
	if err != nil {
		return nil
	}
	last := len(argv) - len(pattern)
	if rule.Action == ActionAllow && last > 0 {
		last = 0
	}
	for at := 0; at <= last; at++ {
		ok := true
		for i, want := range pattern {
			got := argv[at+i]
			if got != want && (i > 0 || path.Base(got) != want) {
				ok = false
				break
			}
		}
		if ok {
			return &Match{RuleID: rule.ID, Action: rule.Action, Reason: "argv match: " + rule.Pattern}
		}
	}
	return nil
}

// strictest returns the more restrictive of two matches; a tie keeps a.
func strictest(a, b *Match) *Match {
	if strictness(b) > strictness(a) {
		return b
	}
	return a
}

func strictness(m *Match) int {
	if m == nil {
		return 0
	}
	switch m.Action {
	case ActionDeny:
		return 3
	case ActionAsk:
		return 2
	}
	return 1
}

func clip(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "..."
	}
	return s
}

// shellKeywords may precede a command without being one.
var shellKeywords = map[string]bool{
	"if": true, "then": true, "else": true, "elif": true, "do": true,
	"while": true, "until": true, "!": true, "{": true, "}": true,
	"time": true, "fi": true, "done": true, "esac": true,
}

var shellNames = map[string]bool{"bash": true, "sh": true, "dash": true, "zsh": true, "ksh": true}

// shellCommandString returns the command string among a shell's arguments, as
// in `sh -c "..."` or `bash -euo pipefail -c "..."`.
func shellCommandString(args []string) (string, bool) {
	for i, a := range args {
		if !strings.HasPrefix(a, "-") {
			if i > 0 && strings.HasPrefix(args[i-1], "-") && strings.HasSuffix(args[i-1], "o") {
				continue // the value of -o
			}
			return "", false // a script file: what follows is its arguments
		}
		if !strings.HasPrefix(a, "--") && strings.Contains(a, "c") {
			// More options may sit before the string: bash -c -e "..."
			for _, body := range args[i+1:] {
				if !strings.HasPrefix(body, "-") {
					return body, true
				}
			}
			return "", false
		}
	}
	return "", false
}

// inlineScript returns the command string a call hands to a shell, also when
// the shell sits behind a wrapper (timeout 30 bash -c "...").
func inlineScript(argv []string) string {
	for i, w := range argv {
		if shellNames[path.Base(w)] {
			if body, ok := shellCommandString(argv[i+1:]); ok {
				return body
			}
		}
	}
	return ""
}

// scriptCommands splits a shell script into the argv of each command it
// contains, including command substitutions and `sh -c` strings. opaque is
// non-empty when some command cannot be determined statically.
func scriptCommands(src string, depth int) (cmds [][]string, opaque string) {
	if depth > scriptMaxDepth {
		return nil, "commands nested too deeply"
	}
	note := func(why string) {
		if opaque == "" {
			opaque = why
		}
	}
	nested := func(body string) {
		sub, why := scriptCommands(body, depth+1)
		cmds = append(cmds, sub...)
		if why != "" {
			note(why)
		}
	}
	segments, subs := shellSegments(src)
	for _, body := range subs {
		nested(body)
	}
	for _, seg := range segments {
		argv := seg.words
		for len(argv) > 0 && (shellKeywords[argv[0]] || isAssignment(argv[0])) {
			argv = argv[1:]
		}
		if len(argv) == 0 {
			continue
		}
		cmds = append(cmds, argv)
		name := path.Base(argv[0])
		if strings.HasPrefix(argv[0], "$") {
			note("the command is the variable " + clip(argv[0], 40))
		}
		for i, w := range argv {
			base := path.Base(w)
			switch {
			case w == "eval":
				note("eval")
			case shellNames[base]:
				rest := argv[i+1:]
				if seg.piped && len(rest) == 0 {
					note("input piped into " + base)
				}
				if body, ok := shellCommandString(rest); ok {
					if strings.HasPrefix(body, "$") {
						note(base + " -c with a variable")
					}
					nested(body)
				}
			}
		}
		if name == "source" || name == "." {
			note("sourcing another file")
		}
	}
	return cmds, opaque
}

type shellSegment struct {
	words []string
	piped bool // the command reads the previous command's output
}

// shellSegments tokenizes shell source into simple commands, returning the
// bodies of command substitutions separately. Quotes are removed, comments
// dropped, and backslash escapes resolved, so `sql""map` reads as sqlmap.
func shellSegments(src string) (segs []shellSegment, subs []string) {
	var (
		cur    shellSegment
		word   strings.Builder
		inWord bool
	)
	endWord := func() {
		if inWord {
			cur.words = append(cur.words, word.String())
			word.Reset()
			inWord = false
		}
	}
	endCommand := func(piped bool) {
		endWord()
		if len(cur.words) > 0 {
			segs = append(segs, cur)
		}
		cur = shellSegment{piped: piped}
	}
	// substitution consumes a $(...) or `...` starting at i and returns the
	// index of its last byte. The word keeps a "$" marker, so a command that
	// IS a substitution still reads as dynamic.
	substitution := func(i int) int {
		body, end := "", 0
		if src[i] == '`' {
			n := strings.IndexByte(src[i+1:], '`')
			if n < 0 {
				n = len(src) - i - 1
			}
			body, end = src[i+1:i+1+n], i+1+n
		} else {
			end = closingParen(src, i+1)
			body = src[i+2 : min(end, len(src))]
		}
		subs = append(subs, body)
		word.WriteString("$()")
		inWord = true
		return end
	}
	isSub := func(i int) bool {
		return src[i] == '`' || (src[i] == '$' && i+1 < len(src) && src[i+1] == '(')
	}
	for i := 0; i < len(src); i++ {
		c := src[i]
		switch {
		case c == '\\' && i+1 < len(src):
			i++
			if src[i] == '\r' && i+1 < len(src) && src[i+1] == '\n' {
				i++
			}
			if src[i] != '\n' { // backslash-newline joins lines
				word.WriteByte(src[i])
				inWord = true
			}
		case c == '\'':
			inWord = true
			for i++; i < len(src) && src[i] != '\''; i++ {
				word.WriteByte(src[i])
			}
		case c == '"':
			inWord = true
			for i++; i < len(src) && src[i] != '"'; i++ {
				switch {
				case src[i] == '\\' && i+1 < len(src):
					i++
					word.WriteByte(src[i])
				case isSub(i):
					i = substitution(i)
				default:
					word.WriteByte(src[i])
				}
			}
		case isSub(i):
			i = substitution(i)
		case c == '#' && !inWord:
			for i+1 < len(src) && src[i+1] != '\n' {
				i++
			}
		case c == ' ' || c == '\t' || c == '\r':
			endWord()
		case c == '|':
			or := i+1 < len(src) && src[i+1] == '|'
			if or {
				i++
			}
			endCommand(!or)
		case c == '&' && i > 0 && (src[i-1] == '>' || src[i-1] == '<'):
			endWord() // the descriptor half of 2>&1
		case c == '\n' || c == ';' || c == '&' || c == '(' || c == ')':
			endCommand(false)
		case c == '<' || c == '>':
			endWord()
		default:
			word.WriteByte(c)
			inWord = true
		}
	}
	endCommand(false)
	return segs, subs
}

// closingParen returns the index of the parenthesis closing the one at open,
// ignoring quoted parentheses, or len(src) when it is never closed.
func closingParen(src string, open int) int {
	depth := 0
	quote := byte(0)
	for i := open; i < len(src); i++ {
		c := src[i]
		switch {
		case c == '\\' && quote != '\'':
			i++
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '\'' || c == '"':
			quote = c
		case c == '(':
			depth++
		case c == ')':
			if depth--; depth == 0 {
				return i
			}
		}
	}
	return len(src)
}
