package policy

// DefaultDenylist is the code-owned rule set every pipeline carries: rules an
// operator creates can never allow these past, because the denylist is
// evaluated first and its action is forced to deny (NewRules).
//
// The patterns are intentionally narrow - each one describes a command whose
// only plausible outcome is damage to the machine running the worker. They
// match the rendered call (tool + argv/URL/args), so they cover the shell
// tools without constraining HTTP probing.

// DefaultAsklist is the code-owned ask set: calls that inject into the
// target or reach into systems beyond the web tier ask the operator first.
// Unlike the denylist these are regular rules - turbo (the operator's own
// live switch) auto-approves them with an audit trail; without turbo every
// call blocks on the approvals queue. Patterns are argv-prefix arrays
// (RuleArgv): they match the actual binary the sandbox will run, positionally.
func DefaultAsklist() []Rule {
	rules := []Rule{
		{
			ID:      "ask-sqli",
			Kind:    RuleArgv,
			Pattern: `["sqlmap"]`,
			Action:  ActionAsk,
		},
		{
			ID:      "ask-xss",
			Kind:    RuleArgv,
			Pattern: `["dalfox"]`,
			Action:  ActionAsk,
		},
	}
	// The tier-3 heavy suite: tool-name string rules (the rendered call
	// always starts with the tool name - immune to argv content such as
	// msfvenom's assignment-shaped LHOST= tokens, which the argv matcher
	// refuses by design), plus binary argv-prefix rules so raw single
	// commands through bash are caught too. hash_lookup is deliberately
	// NOT ask-gated: it is the safe show-only path.
	for _, tool := range []string{
		"msf_run", "msf_venom", "nxc_sweep", "impacket", "winrm_shell",
		"hydra_spray", "mitm_flow", "pivot", "responder",
	} {
		rules = append(rules, Rule{
			ID:      "ask-heavy-" + tool,
			Kind:    RuleString,
			Pattern: tool,
			Action:  ActionAsk,
		})
	}
	for _, prefix := range []string{
		"msfconsole", "msfvenom", "netexec", "evil-winrm", "hydra",
		"mitmdump", "chisel", "ligolo-proxy", "responder",
		"secretsdump.py", "GetNPUsers.py", "GetUserSPNs.py", "wmiexec.py",
		"smbexec.py", "psexec.py", "atexec.py", "dcomexec.py",
		"lookupsid.py", "reg.py", "samrdump.py", "smbclient.py",
		"ticketer.py", "GetADUsers.py", "getST.py", "getTGT.py",
	} {
		rules = append(rules, Rule{
			ID:      "ask-heavy-bin-" + prefix,
			Kind:    RuleArgv,
			Pattern: `["` + prefix + `"]`,
			Action:  ActionAsk,
		})
	}
	return rules
}

// DefaultDenylist returns a fresh copy so callers can append without
// mutating a package-level slice. Action is set to deny explicitly (NewRules
// would force it anyway) so the console's read-only view renders truthfully.
func DefaultDenylist() []Rule {
	return []Rule{
		{
			ID:      "deny-http-delete",
			Kind:    RuleRegex,
			Pattern: `(?i)\b(curl|wget)\b.*(\s-X[=\s]|--request[=\s]+|--method[=\s]+)['"]?DELETE\b`,
			Action:  ActionDeny,
		},
		{
			ID:      "deny-kill-all",
			Kind:    RuleRegex,
			Pattern: `(?i)\bkill(all)?\b.*\s(-1|-KILL|-9|--signal\s+(KILL|9))\s*$`,
			Action:  ActionDeny,
		},
		{
			ID:      "deny-firewall-flush",
			Kind:    RuleRegex,
			Pattern: `(?i)\b(iptables|ip6tables|nft)\b.*(\s-F\b|--flush\b|flush\s+ruleset)`,
			Action:  ActionDeny,
		},
		{
			ID:      "deny-disk-overwrite",
			Kind:    RuleRegex,
			Pattern: `(?i)\bdd\b.*\bof=/dev/(sd|hd|vd|nvme|mmcblk)`,
			Action:  ActionDeny,
		},
		{
			ID:      "deny-file-api-delete",
			Kind:    RuleRegex,
			Pattern: `(?i)\b(os\.remove|shutil\.rmtree|fs\.rmSync|fs\.unlinkSync|fs\.rmdirSync)\b`,
			Action:  ActionDeny,
		},
		{
			ID:      "deny-fork-bomb",
			Kind:    RuleRegex,
			Pattern: `:\s*\(\s*\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:`,
			Action:  ActionDeny,
		},
	}
}
