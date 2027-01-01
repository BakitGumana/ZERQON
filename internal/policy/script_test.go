package policy

import "testing"

func TestScriptBodyIsClassified(t *testing.T) {
	rules := NewRules(append([]Rule{
		{ID: "op-deny-rm", Kind: RuleArgv, Pattern: `["rm","-rf"]`, Action: ActionDeny},
		{ID: "op-allow-curl", Kind: RuleArgv, Pattern: `["curl"]`, Action: ActionAllow},
	}, DefaultAsklist()...), nil)
	cases := []struct {
		name, script string
		want         RuleAction // "" = no rule applies
	}{
		{"harmless", "#!/bin/bash\n# sqlmap is not used here\njq .id resp.json | sort -u > out.txt 2>&1\n", ""},
		{"direct", "sqlmap -u \"$1\" --batch", ActionAsk},
		{"absolute path", "/usr/bin/sqlmap -u x", ActionAsk},
		{"wrapper", "timeout 30 sqlmap -u x", ActionAsk},
		{"with expansion and redirect", "sqlmap -u \"${URL}\" > /tmp/o 2>&1", ActionAsk},
		{"second in a list", "cd /tmp && hydra -l a", ActionAsk},
		{"after a pipe", "cat hosts | xargs -n1 hydra", ActionAsk},
		{"inside if", "if true; then hydra -l a; fi", ActionAsk},
		{"substitution", "out=$(sqlmap -u x)", ActionAsk},
		{"quoted substitution", "echo \"got $(sqlmap -u x)\"", ActionAsk},
		{"backticks", "echo `sqlmap -u x`", ActionAsk},
		{"sh -c", "bash -lc 'sqlmap -u x'", ActionAsk},
		{"split by quotes", "sql\"\"map -u x", ActionAsk},
		{"line continuation", "sql\\\nmap -u x", ActionAsk},
		{"python launcher", "python3 /opt/secretsdump.py x", ActionAsk},
		{"deny beats ask", "sqlmap -u x; rm -rf /task", ActionDeny},
		{"allowed name as an argument", "sqlmap curl", ActionAsk},
		{"allowed command hiding another", "curl \"$(sqlmap -u x)\"", ActionAsk},
		{"allowed command", "curl -s x", ActionAllow},
		{"eval", "eval \"$1\"", ActionAsk},
		{"variable command", "$TOOL -u x", ActionAsk},
		{"piped into a shell", "curl -s x | sh", ActionAsk},
		{"unterminated", "echo $(sqlmap -u x", ActionAsk},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m := rules.Match(&Call{Tool: "mk_helper", Script: c.script,
				Command: []string{"bash", "/task/scripts/mk_helper.sh"}})
			got := RuleAction("")
			if m != nil {
				got = m.Action
			}
			if got != c.want {
				t.Fatalf("match = %+v, want %q", m, c.want)
			}
		})
	}
}

func TestScriptAllowDoesNotCoverRuledBinary(t *testing.T) {
	// An allow on the invocation clears an unreadable script, not a ruled one.
	rules := NewRules(append([]Rule{
		{ID: "op-allow", Kind: RuleArgv, Pattern: `["bash","/task/scripts/mk_x.sh"]`, Action: ActionAllow},
	}, DefaultAsklist()...), nil)
	call := &Call{Tool: "mk_x", Command: []string{"bash", "/task/scripts/mk_x.sh"}, Script: `eval "$1"`}
	if m := rules.Match(call); m == nil || m.Action != ActionAllow {
		t.Fatalf("opaque script under an explicit allow: %+v", m)
	}
	call.Script = "sqlmap -u x"
	if m := rules.Match(call); m == nil || m.Action != ActionAsk {
		t.Fatalf("ruled binary under an allow for the wrapper: %+v", m)
	}
}
