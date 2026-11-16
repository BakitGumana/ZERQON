package detection

import (
	"fmt"
	"strings"

	"github.com/IloveSinigang666/roastmywebsite/internal/core"
)

// AttackScenario derives the attacker's step-by-step walkthrough for a
// finding, in two layers: "on this target" (built from the scanner's own
// evidence — the real URL, the exact payload that worked, the observed
// response) and "manual escalation" (methodology-level techniques a
// pentester would try next). Every path closes with the defender's
// priority fix. Steps reference only what this scan actually observed.
func AttackScenario(cand *core.Candidate) []string {
	kind := cand.Kind
	param := cand.Kind
	if i := strings.Index(kind, ":"); i >= 0 {
		param = kind[i+1:]
	}
	kindFamily := kind
	if i := strings.Index(kind, ":"); i >= 0 {
		kindFamily = kind[:i]
	}
	url := cand.URL
	if url == "" {
		url = cand.Asset
	}

	var steps []string
	switch {
	case kindFamily == "chain":
		// the chain's Reasoning IS the narrative: rule match + ingredients
		return append([]string{"The chain combines verified findings into one breach path:"}, cand.Reasoning...)
	case kindFamily == "sqli-error":
		engine := "sql"
		if strings.Contains(cand.Title, ", ") {
			if i := strings.Index(cand.Title, ", "); i >= 0 {
				engine = strings.TrimSuffix(strings.Split(cand.Title[i+2:], " —")[0], ")")
			}
		}
		steps = []string{
			fmt.Sprintf("Recon: %s at %s confirms %s reaches %s unescaped — the error is a live oracle, not a guess.", kind, url, param, engine),
			fmt.Sprintf("Replay: open %s — this exact request reproduces the database error.", url),
			fmt.Sprintf("Escalate: use the boolean/time oracle to enumerate tables and columns, then dump credential stores (automated: sqlmap -u '%s' --level=3 --batch; manual: UNION extraction with the leaked schema hints).", url),
			"Impact: password hashes and session data leave the database; credential reuse turns one dump into domain-wide access.",
			"Defender priority: parameterized queries everywhere the parameter touches SQL; rotate any exposed credentials after fixing.",
		}
	case kindFamily == "sqli-boolean":
		steps = []string{
			fmt.Sprintf("Recon: %s answers differently to a TRUE vs FALSE SQL condition — a blind oracle with no error needed.", url),
			fmt.Sprintf("Replay: compare %s (true) against the FALSE variant recorded in the evidence diff.", url),
			fmt.Sprintf("Escalate: binary-extract data character by character through the oracle (sqlmap --technique=B), or chain into login bypass where the parameter feeds authentication."),
			"Impact: full database read access without any error output — invisible to naive monitoring.",
			"Defender priority: parameterized queries; alert on anomalous per-parameter response-size patterns.",
		}
	case kindFamily == "sqli-time":
		steps = []string{
			fmt.Sprintf("Recon: a sleep payload through %s delays the response reproducibly — the input reaches a wait/exec path in the database.", url),
			fmt.Sprintf("Replay: time %s against the baseline median recorded in the evidence.", url),
			fmt.Sprintf("Escalate: the same oracle extracts data one bit at a time (sqlmap --technique=T); works even when errors and booleans are suppressed."),
			"Impact: full blind read of the database.",
			"Defender priority: parameterized queries; server-side query timeouts to blunt time-based extraction.",
		}
	case kindFamily == "xss-reflected":
		steps = []string{
			fmt.Sprintf("Craft: send a victim the link %s — the breakout payload is embedded and reflects unescaped.", url),
			"Deliver: the link reaches the victim via email, chat, or a post on a page they trust (your domain gives it legitimacy).",
			"Impact: the payload executes in the victim's session — read page content, perform actions as them, or hook the browser for persistence.",
			"Escalate: if session cookies lack HttpOnly (see session findings), the script can read them directly and full session hijack follows.",
			"Defender priority: contextual output encoding at the reflection point; a restrictive Content-Security-Policy blunts every variant.",
		}
	case kindFamily == "dom-xss":
		steps = []string{
			fmt.Sprintf("Craft: the payload rides in %s and a client-side sink consumes it — confirmed by real execution in a browser.", url),
			"Deliver: same as reflected XSS — the crafted link must reach a victim (fragment variants survive even link sanitizers).",
			"Impact: client-side execution in the victim's session; server logs may show no trace of the payload.",
			"Defender priority: never pass URL parameters or location.hash into innerHTML/document.write; use textContent.",
		}
	case kindFamily == "idor":
		steps = []string{
			fmt.Sprintf("Recon: %s returns one object per identifier, and the scan showed different ids return different data with no authorization difference.", url),
			fmt.Sprintf("Replay: fetch %s — then enumerate neighboring identifiers (the scan used the object ids the crawl actually observed).", url),
			fmt.Sprintf("Escalate: script the enumeration across the id range, harvest other users' records, and check whether the same objects are readable without any session (the scan's anonymous differential recorded the answer)."),
			"Impact: bulk exposure of other users' records — PII, financial or institutional data.",
			"Defender priority: enforce object-level authorization (check the requester owns the object) — not just authentication.",
		}
	case kindFamily == "ssti":
		steps = []string{
			fmt.Sprintf("Recon: the canary %q through %s was EVALUATED by the template engine — attacker input executes as code, not as text.", url, param),
			fmt.Sprintf("Escalate: template-specific payloads read files and execute commands (Jinja2 family: {{ config }}, then class-mro chains to subprocess; FreemanMarker: builtins access)."),
			"Impact: commonly full server takeover — this is RCE-adjacent, the highest-impact class in this report.",
			"Defender priority: never pass user input into template strings; render data through variables only.",
		}
	case kindFamily == "proto-pollution":
		steps = []string{
			fmt.Sprintf("Recon: %s accepts __proto__/constructor merge shapes — object prototypes are attacker-writable.", url),
			fmt.Sprintf("Escalate: hunt gadgets — client-side config objects read polluted keys (XSS via innerHTML gadgets), server-side privileged flags (is_admin checks reading polluted values)."),
			"Impact: gadget-dependent — XSS, authentication bypass or RCE.",
			"Defender priority: null-prototype objects for merges; reject __proto__/constructor/prototype keys at the parser boundary.",
		}
	case kindFamily == "mass-assign":
		steps = []string{
			fmt.Sprintf("Recon: %s accepted a submit enriched with %q — the server binds request fields to the model without an allowlist.", url, param),
			fmt.Sprintf("Replay: resubmit with the privilege field, then verify server-side state (re-login, reload the profile) to confirm the role actually changed."),
			"Impact: self-service privilege escalation to admin.",
			"Defender priority: bind only allowlisted fields; reject unknown parameters loudly.",
		}
	case kindFamily == "ip-trust-bypass":
		steps = []string{
			fmt.Sprintf("Recon: %s answered 403 anonymous but 200 when the request claimed X-Forwarded-For: 127.0.0.1.", url),
			fmt.Sprintf("Replay: add X-Forwarded-For: 127.0.0.1 to any request — no other credential is needed."),
			"Impact: the admin surface is reachable from anywhere; every protection on that path is decorative.",
			"Defender priority: never authorize from client-supplied headers; use network segmentation or real authentication.",
		}
	case kindFamily == "header-reflection":
		steps = []string{
			fmt.Sprintf("Recon: header values injected at %s are reflected into the response.", url),
			fmt.Sprintf("Escalate: the same reflection persists wherever admins view request logs, analytics or error reports — a stored payload in an admin-context page."),
			"Impact: XSS against privileged users without any link containing a payload.",
			"Defender priority: encode header-derived output like any other user input.",
		}
	case kindFamily == "reset-poisoning":
		steps = []string{
			fmt.Sprintf("Recon: the reset flow at %s composes its link from the request-supplied Host — the scan's poisoned-host response leaked the attacker-hosted link.", url),
			fmt.Sprintf("Replay: request a reset for any victim email with Host/X-Forwarded-Host pointed at an attacker domain — the token arrives at the attacker."),
			"Impact: account takeover of any user the attacker can email — no interaction beyond the victim's own reset request.",
			"Defender priority: compose reset links from server-side configuration only.",
		}
	case kindFamily == "race-condition":
		steps = []string{
			fmt.Sprintf("Recon: %s accepted multiple simultaneous identical submits — no idempotency key or lock.", url),
			fmt.Sprintf("Replay: fire the same request in parallel (Turbo Intruder-style racing) — every accepted submit is a fresh object."),
			"Impact: double-spend, duplicate redemption or repeated claims — direct financial or inventory damage.",
			"Defender priority: idempotency keys + a unique constraint per user and action; reject duplicates transactionally.",
		}
	case strings.HasPrefix(kindFamily, "open-redirect"):
		steps = []string{
			fmt.Sprintf("Craft: %s redirects to any host — embed it in a phishing link; the victim sees your trusted domain first.", url),
			"Deliver: the victim clicks, lands on the attacker page (which can clone your login), and the referer/context still carries your brand.",
			"Impact: credential phishing with your domain's legitimacy.",
			"Defender priority: allowlist redirect targets; reject absolute URLs to foreign hosts.",
		}
	case strings.HasPrefix(kindFamily, "cors"):
		steps = []string{
			fmt.Sprintf("Recon: %s answers CORS headers that allow foreign origins to read responses.", url),
			fmt.Sprintf("Escalate: host a page that fetches the endpoint with the victim's browser — the response (with their session) is readable cross-origin if credentials are allowed."),
			"Impact: authenticated data exfiltration by any website the victim visits.",
			"Defender priority: reflect only exact trusted origins; never combine wildcards with credentials.",
		}
	case strings.HasPrefix(kindFamily, "ssrf") || kindFamily == "oob-http":
		steps = []string{
			fmt.Sprintf("Recon: %s makes the server fetch attacker-controlled URLs (the scan's evidence shows internal/cloud data returned).", url),
			fmt.Sprintf("Escalate: pivot from the server's position — internal-only services, cloud metadata endpoints (169.254.169.254 → IAM credentials), and file reads where the scheme allows."),
			"Impact: cloud credential theft → infrastructure takeover; internal network reconnaissance.",
			"Defender priority: egress allowlisting; block link-local and metadata addresses; reject file schemes.",
		}
	case kindFamily == "csrf-missing":
		steps = []string{
			fmt.Sprintf("Craft: host a page that auto-submits the form at %s — the victim's browser attaches their session automatically.", url),
			"Deliver: the authenticated victim merely visits the attacker page.",
			"Impact: the action executes as the victim — profile changes, purchases, role requests.",
			"Defender priority: per-session CSRF tokens verified server-side; SameSite cookies as the second layer.",
		}
	case kindFamily == "exposed" || kindFamily == "env-file" || kindFamily == "aws-creds" || kindFamily == "ssh-key" || kindFamily == "db-dump" || kindFamily == "creds-json" || kindFamily == "git-repo" || kindFamily == "config-backup":
		steps = []string{
			fmt.Sprintf("Recon: %s is publicly served — the scan retrieved its contents.", url),
			fmt.Sprintf("Escalate: use what the file contains — database credentials (direct DB access), API keys (cloud access), private keys (server impersonation), source (further vulnerability discovery)."),
			"Impact: anything in the file is effectively compromised RIGHT NOW — treat those secrets as rotated-and-lost.",
			"Defender priority: remove the file from the web root, then rotate every credential it contained (rotation is not optional once exposed).",
		}
	case strings.HasPrefix(kindFamily, "playbook"):
		steps = []string{
			fmt.Sprintf("Recon: the stack fingerprint predicted this exposure and %s confirmed it live.", url),
			fmt.Sprintf("Escalate: per the playbook entry — the endpoint grants the documented access (user enumeration, admin surface, internal config)."),
			"Impact: depends on the endpoint — each grants a foothold the attacker would otherwise have to discover.",
			"Defender priority: restrict the endpoint to trusted networks or remove it from production.",
		}
	case strings.HasPrefix(kindFamily, "missing-header") || strings.HasPrefix(kindFamily, "cookie-") || strings.HasPrefix(kindFamily, "session-") || strings.HasPrefix(kindFamily, "session-flags"):
		steps = []string{
			fmt.Sprintf("Recon: the missing protection at %s removes one layer an attacker chain relies on (XSS impact, session theft, clickjacking).", url),
			fmt.Sprintf("Escalate: combine with other findings — missing CSP upgrades any XSS to persistent impact; missing cookie flags make session theft trivial after any XSS or HTTP downgrade."),
			"Impact: a force multiplier for every other finding in this report.",
			"Defender priority: apply the header/attribute — it is a one-line change with chain-breaking effect.",
		}
	default:
		steps = []string{
			fmt.Sprintf("Recon: the finding at %s is documented in the description with its verification evidence.", url),
			fmt.Sprintf("Escalate: assess impact in the context of this application — the evidence shows exactly what the server accepted or exposed."),
			"Defender priority: apply the remediation, then re-scan to confirm the finding is gone.",
		}
	}
	return steps
}
