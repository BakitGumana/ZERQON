package policy

// DefaultDenylist is the code-owned rule set every pipeline carries: rules an
// operator creates can never allow these past, because the denylist is
// evaluated first and its action is forced to deny (NewRules).
//
// The patterns are intentionally narrow — each one describes a command whose
// only plausible outcome is damage to the machine running the worker. They
// match the rendered call (tool + argv/URL/args), so they cover the shell
// tools without constraining HTTP probing.

// DefaultDenylist returns a fresh copy so callers can append without
// mutating a package-level slice.
func DefaultDenylist() []Rule {
	return []Rule{
		{
			ID:      "deny-http-delete",
			Kind:    RuleRegex,
			Pattern: `(?i)\b(curl|wget)\b.*(\s-X[=\s]|--request[=\s]+|--method[=\s]+)['"]?DELETE\b`,
		},
		{
			ID:      "deny-kill-all",
			Kind:    RuleRegex,
			Pattern: `(?i)\bkill(all)?\b.*\s(-1|-KILL|-9|--signal\s+(KILL|9))\s*$`,
		},
		{
			ID:      "deny-firewall-flush",
			Kind:    RuleRegex,
			Pattern: `(?i)\b(iptables|ip6tables|nft)\b.*(\s-F\b|--flush\b|flush\s+ruleset)`,
		},
		{
			ID:      "deny-disk-overwrite",
			Kind:    RuleRegex,
			Pattern: `(?i)\bdd\b.*\bof=/dev/(sd|hd|vd|nvme|mmcblk)`,
		},
		{
			ID:      "deny-file-api-delete",
			Kind:    RuleRegex,
			Pattern: `(?i)\b(os\.remove|shutil\.rmtree|fs\.rmSync|fs\.unlinkSync|fs\.rmdirSync)\b`,
		},
		{
			ID:      "deny-fork-bomb",
			Kind:    RuleRegex,
			Pattern: `:\s*\(\s*\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:`,
		},
	}
}
