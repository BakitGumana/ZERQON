// Package cli wires the cobra command tree. Shared flags live here once —
// the v1 Python CLI copy-pasted ~40 flags across three commands.
package cli

import (
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// Version is overridden at build time via -ldflags.
var Version = "2.0.0-dev"

// Source is the canonical project home, shown in --version and the console:
// copies that strip this line are license violations.
const Source = "github.com/IloveSinigang666/zerqon"

var rootCmd = &cobra.Command{
	Use:   "zerqon",
	Short: "ZERQON — authorised website vulnerability assessment",
	Long: `ZERQON v2 (Go) — ` + Source + `

Reconnaissance and vulnerability checks for targets you own or have
explicit written permission to test. Run with no arguments for the
interactive console.

Licensed under AGPL-3.0. Copyright 2026 IloveSinigang666.`,
	SilenceUsage: true,
}

func init() {
	rootCmd.Version = Version
	rootCmd.SetVersionTemplate("zerqon {{.Version}} · " + Source + " · AGPL-3.0 © 2026 IloveSinigang666\n")
	rootCmd.CompletionOptions.DisableDefaultCmd = true
}

// Execute runs the CLI tree.
func Execute() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

// run normalizes ffuf-style flag spelling and executes the tree. Split
// from Execute so tests exercise the exact production path.
func run(args []string) error {
	if fixed := normalizeFfufFlags(rootCmd, args); fixed != nil {
		rootCmd.SetArgs(fixed)
	}
	return rootCmd.Execute()
}

// normalizeFfufFlags rewrites ffuf-style single-dash long flags to the
// double-dash form pflag actually parses. ffuf spells every flag with one
// dash (`ffuf -mc 200 -ac -of csv`) and muscle memory carries over — but
// cobra reads `-mc` as the shorthand cluster `-m -c` and fails with
// "unknown shorthand flag", or silently misparses (`-of csv` becomes
// `-o f` with "csv" dropped as a positional). A token is rewritten only
// when the name after the dash exactly matches a long flag registered on
// the invoked command, so real shorthands (-u, -w, -t) and shorthand
// value clusters (-ofilename for -o filename) pass through untouched.
// Returns nil when nothing changed (the caller keeps os.Args as-is).
func normalizeFfufFlags(root *cobra.Command, args []string) []string {
	cmd, _, err := root.Find(args)
	if err != nil {
		return nil // unknown command: let Execute report it normally
	}
	registered := map[string]bool{}
	collect := func(fs *pflag.FlagSet) {
		fs.VisitAll(func(f *pflag.Flag) { registered[f.Name] = true })
	}
	collect(cmd.Flags())
	collect(cmd.PersistentFlags())
	collect(cmd.InheritedFlags())
	changed := false
	out := make([]string, len(args))
	copy(out, args)
	for i, arg := range out {
		if arg == "--" {
			break // everything after the terminator is positional
		}
		if len(arg) < 3 || arg[0] != '-' || arg[1] == '-' {
			continue // "", "-", real shorthands and long flags: untouched
		}
		name, val, hasVal := strings.Cut(arg[1:], "=")
		if len(name) < 2 || !registered[name] {
			continue // single chars are shorthand territory; unknown names reach pflag's error
		}
		out[i] = "--" + name
		if hasVal {
			out[i] += "=" + val
		}
		changed = true
	}
	if !changed {
		return nil
	}
	return out
}

// addCommonScanFlags registers the flags shared by scan/recon/roast.
func addCommonScanFlags(cmd *cobra.Command, opts *scanOptions) {
	cmd.Flags().StringVarP(&opts.mode, "mode", "m", "safe", "scan mode: passive|safe|active|aggressive|roast")
	cmd.Flags().StringVar(&opts.engine, "engine", "v1", "execution engine: v1 (classic scanner) | v2 (autonomous campaign: recon ladder + reconn chain, then exploitation)")
	cmd.Flags().Float64Var(&opts.rate, "rate", 2, "requests per second")
	cmd.Flags().IntVar(&opts.concurrency, "concurrency", 5, "per-module concurrency limit")
	cmd.Flags().Float64Var(&opts.timeout, "timeout", 10, "per-request timeout (seconds)")
	cmd.Flags().IntVar(&opts.maxRequests, "max-requests", 5000, "hard request budget for the scan")
	cmd.Flags().StringVar(&opts.proxy, "proxy", "", "HTTP(S) proxy URL")
	cmd.Flags().StringSliceVar(&opts.proxyPool, "proxy-pool", nil, "comma-separated proxy URLs for IP rotation")
	cmd.Flags().BoolVar(&opts.wafEvasion, "waf-evasion", false, "enable the full stealth bundle (jitter, UA/referer rotation, header noise, human timing, auto-backoff)")
	cmd.Flags().BoolVar(&opts.autoBackoff, "auto-backoff", false, "pause and reduce rate on 403/429/503, rotate proxy, then resume")
	cmd.Flags().StringVar(&opts.captchaAction, "captcha-action", "skip", "CAPTCHA handling: skip|pause|abort")
	cmd.Flags().BoolVar(&opts.randomizeHeaders, "randomize-headers", false, "inject browser-realistic noise headers per request")
	cmd.Flags().BoolVar(&opts.rotateReferer, "rotate-referer", false, "rotate Referer header (Google, Bing, DuckDuckGo, direct)")
	cmd.Flags().BoolVar(&opts.humanTiming, "human-timing", false, "occasional 2-5s pauses to simulate reading pages")
	cmd.Flags().StringVar(&opts.payloadEncoding, "payload-encoding", "", "encode payloads: url|double_url|case|comments|unicode|hex|all")
	cmd.Flags().BoolVar(&opts.wafAdapt, "waf-adapt", false, "auto-escalate payload encoding when a WAF blocks probes")
	cmd.Flags().BoolVar(&opts.paramPollution, "param-pollution", false, "HTTP parameter pollution: duplicate params (benign + payload)")
	cmd.Flags().BoolVar(&opts.normalizePaths, "normalize-paths", false, "vary request paths (trailing slash, case, dot segments)")
	cmd.Flags().BoolVar(&opts.rotateProtocol, "rotate-protocol", false, "alternate HTTP/1.1 and HTTP/2 per request")
	cmd.Flags().BoolVar(&opts.chunked, "chunked", false, "use chunked transfer encoding for request bodies")
	cmd.Flags().BoolVar(&opts.padRequests, "pad-requests", false, "pad urlencoded bodies to exceed WAF inspection limits")
	cmd.Flags().StringVar(&opts.doh, "doh", "", "DNS-over-HTTPS resolver URL (e.g. https://cloudflare-dns.com/dns-query)")
	cmd.Flags().StringVar(&opts.oobDomain, "oob-domain", "", "wildcard domain resolving to this machine, for out-of-band (SSRF) modules")
	cmd.Flags().StringVar(&opts.oobListen, "oob-listen", "", "OOB callback listener address (default 127.0.0.1:8943)")
	cmd.Flags().BoolVar(&opts.authEnabled, "auth", false, "use provided credentials for authenticated testing")
	cmd.Flags().StringVar(&opts.authCookie, "auth-cookie", "", "raw Cookie header for authenticated requests")
	cmd.Flags().StringVar(&opts.authCookieB, "auth-cookie-b", "", "second role's cookie — enables the multi-role A/B authorization matrix (auth_matrix module)")
	cmd.Flags().StringVar(&opts.authLoginURL, "auth-login-url", "", "login page URL for form login")
	cmd.Flags().StringVar(&opts.authUser, "auth-user", "", "username for form login")
	cmd.Flags().StringVar(&opts.authPass, "auth-pass", "", "password for form login")
	cmd.Flags().BoolVar(&opts.tlsRotate, "tls-rotate", false, "rotate TLS/JA3 fingerprints (utls; runs over HTTP/1.1)")
	cmd.Flags().StringSliceVar(&opts.modules, "modules", nil, "run only these modules (comma-separated)")
	cmd.Flags().StringVar(&opts.output, "output", "", "save report to file")
	cmd.Flags().StringVarP(&opts.format, "format", "f", "table", "report format: table|json|markdown|html|sarif")
	cmd.Flags().BoolVar(&opts.enforceScope, "enforce-scope", false, "confine probes, redirects and crawls to the declared target (+subdomains); default is unconstrained")
	cmd.Flags().StringVar(&opts.failOn, "fail-on", "", "CI mode: exit non-zero when a finding reaches this severity (low|medium|high|critical)")
	cmd.Flags().StringVar(&opts.notifyWebhook, "notify-webhook", "", "POST a completion summary to this webhook URL (Discord/Slack/generic)")
	cmd.Flags().StringVar(&opts.notifyKind, "notify-kind", "generic", "webhook payload style: generic|discord|slack")
	cmd.Flags().StringVar(&opts.workspace, "workspace", "", "assign the scan to a workspace (id or name) — its asset-value context drives impact phrasing in chains/reports")
	cmd.Flags().StringVar(&opts.kevFeed, "kev-feed", "", "opt-in CISA KEV catalog URL (JSON) - annotates CVE findings with known-exploitation facts")
	cmd.Flags().BoolVar(&opts.dryRun, "dry-run", false, "print the full scan plan (modules, ladder, budget) and send ZERO requests (v4)")
	cmd.Flags().BoolVar(&opts.recallMode, "paranoid", false, "recall mode: surface soft-404/declined candidates as filtered findings instead of dropping them (v4)")
	cmd.Flags().BoolVar(&opts.noEgress, "no-egress", false, "transport-level hard switch: LLM, OOB, webhook and feed traffic refused - scan traffic only (v4)")

	// advisory local AI (phase 1): post-scan review of stored evidence only
	cmd.Flags().BoolVar(&opts.llm, "llm", false, "run the advisory local-AI triage after the scan (needs a local model server)")
	cmd.Flags().BoolVar(&opts.noLLM, "no-llm", false, "force local AI off for this scan, overriding any config/env default")
	cmd.Flags().BoolVar(&opts.llmDeep, "llm-deep", false, "use the deep-review model (slower; suspected + inconclusive only)")
	cmd.Flags().StringVar(&opts.llmURL, "llm-url", "", "local model endpoint override (e.g. http://127.0.0.1:11434)")
	cmd.Flags().StringVar(&opts.llmModel, "llm-model", "", "model tag override (e.g. qwen3.5:4b)")
	cmd.Flags().StringVar(&opts.llmFeatures, "llm-features", "", "comma list of analysis passes (triage,report,plan,scraper)")
	cmd.Flags().IntVar(&opts.llmTimeout, "llm-timeout", 0, "per-finding analysis timeout in seconds")
	cmd.Flags().IntVar(&opts.llmBudget, "llm-budget", 0, "token budget for the whole scan's analysis")
}
