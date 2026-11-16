package brain

import (
	"fmt"
	"strings"

	"github.com/IloveSinigang666/roastmywebsite/internal/core"
)

// Playbooks: product-specific checks derived from the detected stack.
// A human pentester who sees "WordPress" immediately checks wp-json user
// enumeration and xmlrpc; generic scanners never do. The playbook module
// probes these paths with the same soft-404 discipline as exposed_files.

type playbook struct {
	match  string // case-insensitive tech-name substring that activates it
	checks []core.PlaybookCheck
}

var playbooks = []playbook{
	{match: "wordpress", checks: []core.PlaybookCheck{
		{Path: "/wp-json/wp/v2/users", Title: "WordPress user enumeration via REST API", Severity: core.SevMedium,
			Why: "the REST API lists usernames, arming credential stuffing", Evidence: []string{"\"slug\"", "\"name\""}},
		{Path: "/xmlrpc.php", Title: "WordPress XML-RPC exposed", Severity: core.SevMedium,
			Why: "xmlrpc enables brute-force amplification and pingback SSRF", Evidence: []string{"XML-RPC server accepts POST requests"}},
		{Path: "/wp-content/debug.log", Title: "WordPress debug log exposed", Severity: core.SevHigh,
			Why: "debug logs leak paths, queries and sometimes credentials", Evidence: []string{"PHP"}},
		{Path: "/readme.html", Title: "WordPress version disclosure via readme", Severity: core.SevInfo,
			Why: "the readme pins the exact WP version for CVE matching", Evidence: []string{"WordPress"}},
	}},
	{match: "moodle", checks: []core.PlaybookCheck{
		{Path: "/admin/settings.php", Title: "Moodle admin settings reachable", Severity: core.SevHigh,
			Why: "admin pages reachable without auth are direct compromise paths", Evidence: []string{"admin"}},
		{Path: "/login/token.php", Title: "Moodle token endpoint exposed", Severity: core.SevLow,
			Why: "the mobile-app token endpoint enables password spraying that blends with normal logins", Evidence: []string{"token", "error"}},
		{Path: "/lib/upgrade.txt", Title: "Moodle version disclosure via upgrade notes", Severity: core.SevInfo,
			Why: "upgrade notes pin the exact Moodle version for CVE matching", Evidence: []string{"release", "version"}},
	}},
	{match: "drupal", checks: []core.PlaybookCheck{
		{Path: "/user/register", Title: "Drupal registration open", Severity: core.SevLow,
			Why: "open registration expands the authenticated attack surface", Evidence: []string{"password", "register"}},
		{Path: "/core/CHANGELOG.txt", Title: "Drupal version disclosure via changelog", Severity: core.SevInfo,
			Why: "the changelog pins the exact Drupal version for CVE matching", Evidence: []string{"drupal", "change"}},
		{Path: "/UPDATE.txt", Title: "Drupal update instructions exposed", Severity: core.SevInfo,
			Why: "update files confirm the exact Drupal version", Evidence: []string{"drupal", "update"}},
	}},
	{match: "joomla", checks: []core.PlaybookCheck{
		{Path: "/administrator/", Title: "Joomla admin panel reachable", Severity: core.SevMedium,
			Why: "exposed admin panels are the first thing attackers enumerate", Evidence: []string{"joomla", "login"}},
		{Path: "/language/en-GB/en-GB.xml", Title: "Joomla version disclosure via language meta", Severity: core.SevInfo,
			Why: "the language meta pins the exact Joomla version", Evidence: []string{"version"}},
	}},
	{match: "ghost", checks: []core.PlaybookCheck{
		{Path: "/ghost/api/content/posts/", Title: "Ghost Content API exposed", Severity: core.SevLow,
			Why: "the content API may expose drafts and private posts without a key", Evidence: []string{"posts"}},
	}},
	{match: "spring", checks: []core.PlaybookCheck{
		{Path: "/actuator", Title: "Spring Boot actuator root exposed", Severity: core.SevMedium,
			Why: "actuator endpoints reveal config, env and health internals", Evidence: []string{"_links"}},
		{Path: "/actuator/env", Title: "Spring Boot env endpoint exposed", Severity: core.SevCritical,
			Why: "the env endpoint leaks configuration secrets and credentials", Evidence: []string{"propertySources", "environments"}},
	}},
	{match: "phpmyadmin", checks: []core.PlaybookCheck{
		{Path: "/phpmyadmin/", Title: "phpMyAdmin exposed", Severity: core.SevHigh,
			Why: "public DB admin panels get brute-forced constantly", Evidence: []string{"phpmyadmin"}},
	}},
	{match: "django", checks: []core.PlaybookCheck{
		{Path: "/admin/", Title: "Django admin reachable", Severity: core.SevMedium,
			Why: "the admin login confirms the framework and invites brute force", Evidence: []string{"django", "admin"}},
		{Path: "/.git/config", Title: "Django project .git exposed", Severity: core.SevCritical,
			Why: "git config leaks the repository layout and often credentials", Evidence: []string{"[core]", "repositoryformatversion"}},
	}},
}

// PlaybookFor derives playbook checks from the detected technology names
// (exported: tests and future callers use it directly).
func PlaybookFor(techs []string) []core.PlaybookCheck {
	var out []core.PlaybookCheck
	seen := map[string]bool{}
	for _, tech := range techs {
		low := strings.ToLower(tech)
		for _, pb := range playbooks {
			if !strings.Contains(low, pb.match) {
				continue
			}
			for _, c := range pb.checks {
				if !seen[c.Path] {
					seen[c.Path] = true
					out = append(out, c)
				}
			}
		}
	}
	return out
}

// attachPlaybooks matches the stack and stores the derived checks.
func attachPlaybooks(mc *core.ModuleContext, t *core.TargetModel) {
	names := make([]string, 0, len(t.Tech))
	for _, te := range t.Tech {
		names = append(names, te.Name)
	}
	checks := PlaybookFor(names)
	if len(checks) == 0 {
		return
	}
	t.AddPlaybook(checks)
	for _, c := range checks {
		t.Playbook = append(t.Playbook, fmt.Sprintf("%s — %s (%s)", c.Title, c.Why, c.Path))
	}
	reason(mc, "summary", fmt.Sprintf("playbook: %d product-specific checks derived from the detected stack (%s)", len(checks), strings.Join(names, ", ")))
}
