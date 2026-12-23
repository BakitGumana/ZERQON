package vuln

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/IloveSinigang666/zerqon/internal/brain"
	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/detection"
)

// baselineBodyForDiff returns the body of an optional probe (nil-safe).
func baselineBodyForDiff(p *core.Probe) string {
	if p == nil {
		return ""
	}
	return p.Body
}

// Injection probes discovered parameters for SQL injection using three
// techniques: error signatures, boolean differential, and time delay.
// All candidates go through the verification pipeline.
type Injection struct {
	SleepSeconds int // delay used by time-based payloads (default 4)
	MaxParams    int // cap on param/endpoint combinations (default 40)
}

func (Injection) Name() string       { return "injection" }
func (Injection) MinMode() core.Mode { return core.ModeActive }

// staticTargetRe matches static-asset URLs: they are served verbatim by
// the server/CDN, so parameters on them can never reach application code,
// let alone a database (seen live: parameters mined from a minified chunk
// were fuzzed against the chunk itself and CDN jitter was read as a
// time-based SQL oracle).
var staticTargetRe = regexp.MustCompile(`(?i)\.(?:js|mjs|css|png|jpe?g|gif|svg|webp|avif|ico|woff2?|ttf|otf|eot|mp4|webm|map)(?:\?|#|$)`)

// doseRe parses (and rewrites) the sleep constant inside a time-based
// payload across all four SQL dialects the module speaks.
var doseRe = regexp.MustCompile(`(?i)(sleep\(|waitfor delay '0:0:)(\d+)`)

// sleepConstant extracts the requested sleep seconds from a payload
// (0 when the dialect carries no parseable constant).
func sleepConstant(payload string) int {
	p := doseRe.FindStringSubmatch(payload)
	if p == nil {
		return 0
	}
	n, err := strconv.Atoi(p[2])
	if err != nil {
		return 0
	}
	return n
}

// dosePayload rewrites a time-based payload's sleep constant to n — the
// dose-response probe: a real oracle scales with the dose, noise does not.
func dosePayload(payload string, n int) string {
	return doseRe.ReplaceAllStringFunc(payload, func(m string) string {
		p := doseRe.FindStringSubmatch(m)
		return p[1] + strconv.Itoa(n)
	})
}

type param struct {
	u      string
	name   string
	post   bool       // probe via POST form body instead of GET query
	fields url.Values // other form fields to echo on every POST
}

func (in Injection) Run(ctx context.Context, mc *core.ModuleContext) error {
	params := in.targets(mc)
	if len(params) == 0 {
		return nil
	}
	// role-aware probing: parameters the brain classified as tokens
	// (csrf/session/nonce) are never attacked - probing them burns budget
	// and yields false positives. Sort/order params get ORDER BY payloads
	// instead of the classic OR/1=1 strings.
	skipped := 0
	var kept []param
	for _, p := range params {
		if mc.Shared != nil && mc.Shared.Brain() != nil && mc.Shared.Brain().RoleFor(p.u, p.name) == core.RoleToken {
			skipped++
			continue
		}
		kept = append(kept, p)
	}
	if skipped > 0 {
		brain.Reason(mc, "hypothesis", fmt.Sprintf("injection: skipped %d token-like parameters (csrf/session/nonce) - not injectable, probing them only burns budget", skipped))
	}
	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(mc.Settings.Concurrency)
	for _, p := range kept {
		p := p
		g.Go(func() error { return in.probe(gctx, mc, p) })
	}
	return g.Wait()
}

// targets flattens crawl-discovered params into a bounded, priority-ordered
// list (high-signal names first), shrinking the list when the request
// budget is running low.
func (in Injection) targets(mc *core.ModuleContext) []param {
	max := in.MaxParams
	if max <= 0 {
		max = 40
	}
	if left := mc.BudgetLeft(); left > 0 && left < int64(150) {
		max /= 2 // budget-aware: concentrate on fewer params
	}
	var out []param
	seen := map[string]bool{}
	all := mc.Shared.Params()
	keys := make([]string, 0, len(all))
	for k := range all {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	skippedStatic := 0
	for _, u := range keys {
		if staticTargetRe.MatchString(u) {
			// static assets are served verbatim: parameters on them can
			// never reach application code, let alone a database
			skippedStatic++
			continue
		}
		for _, name := range all[u] {
			key := u + "|" + name
			if !seen[key] {
				seen[key] = true
				out = append(out, param{u: u, name: name})
			}
		}
		if len(out) >= max {
			break
		}
	}
	if skippedStatic > 0 {
		brain.Reason(mc, "hypothesis", fmt.Sprintf("injection: skipped %d static-asset URL(s) — parameters on .js/.css/image files are served verbatim and cannot reach a database", skippedStatic))
	}
	if len(out) == 0 {
		base, err := core.BaseURL(mc.Settings.Target)
		if err != nil {
			return nil
		}
		out = []param{{u: base, name: "id"}}
	}
	// POST forms discovered by the crawler are the highest-signal targets:
	// probe the first field, echoing the rest.
	for action, fields := range mc.Shared.Forms() {
		if len(fields) == 0 {
			continue
		}
		fv := url.Values{}
		for _, other := range fields[1:] {
			fv.Set(other, "1")
		}
		out = append(out, param{u: action, name: fields[0], post: true, fields: fv})
	}
	if len(out) > max {
		out = out[:max]
	}
	sort.Slice(out, func(i, j int) bool {
		// POST forms first, then parameter-name priority, then URL
		if out[i].post != out[j].post {
			return out[i].post
		}
		pi, pj := core.ParamPriority(out[i].name), core.ParamPriority(out[j].name)
		if pi != pj {
			return pi < pj
		}
		if out[i].u != out[j].u {
			return out[i].u < out[j].u
		}
		return out[i].name < out[j].name
	})
	return out
}

// setParamAlways returns u with `name` set to `value`, ALWAYS fully
// URL-encoding it. Used for the char-survival canary: its raw `%`, `#` and
// spaces would trip setParam's pre-encoded heuristic and corrupt the URL.
func setParamAlways(rawURL, name, value string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	q := u.Query()
	q.Set(name, value)
	u.RawQuery = q.Encode()
	return u.String()
}

// setParam returns u with `name` set to `value`, preserving other params.
// A value that is already percent-encoded (from --payload-encoding) is
// appended raw so it is not double-encoded.
func setParam(rawURL, name, value string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	q := u.Query()
	q.Set(name, value)
	if strings.Contains(value, "%") && !strings.Contains(value, "%25") {
		// pre-encoded: rebuild the raw query without re-encoding the value
		var parts []string
		for k, vs := range q {
			for _, v := range vs {
				if k == name {
					continue
				}
				parts = append(parts, url.QueryEscape(k)+"="+v)
			}
		}
		parts = append(parts, url.QueryEscape(name)+"="+value)
		u.RawQuery = strings.Join(parts, "&")
		return u.String()
	}
	u.RawQuery = q.Encode()
	return u.String()
}

// setParamHPP builds an HTTP-parameter-pollution probe: the same parameter
// appears twice — a benign value first, then the payload.
func setParamHPP(rawURL, name, benign, value string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	var parts []string
	for k, vs := range u.Query() {
		for _, v := range vs {
			if k == name {
				continue
			}
			parts = append(parts, url.QueryEscape(k)+"="+url.QueryEscape(v))
		}
	}
	parts = append(parts, url.QueryEscape(name)+"="+url.QueryEscape(benign))
	if strings.Contains(value, "%") && !strings.Contains(value, "%25") {
		parts = append(parts, url.QueryEscape(name)+"="+value)
	} else {
		parts = append(parts, url.QueryEscape(name)+"="+url.QueryEscape(value))
	}
	u.RawQuery = strings.Join(parts, "&")
	return u.String()
}

// noteWAF escalates the scan's encoding ladder when a WAF blocked a probe
// (--waf-adapt).
func noteWAF(mc *core.ModuleContext, resp *core.Probe) {
	if resp == nil || !mc.Settings.WAFAdapt {
		return
	}
	if w := detection.DetectWAF(resp); w != nil && w.Blocked {
		mc.ReportWAFBlock()
	}
}

func (in Injection) probe(ctx context.Context, mc *core.ModuleContext, p param) error {
	sleep := in.SleepSeconds
	if sleep <= 0 {
		sleep = 4
	}
	role := core.RoleFreeText
	var variance float64
	if mc.Shared != nil && mc.Shared.Brain() != nil {
		role = mc.Shared.Brain().RoleFor(p.u, p.name)
		variance = mc.Shared.Brain().Noise.BodyVariance
	}
	brain.Reason(mc, "hypothesis", fmt.Sprintf("injection: probing %s %q (role %s, target noise %.2f) with error/boolean/time techniques", p.u, p.name, role, variance))
	get := func(val string) (*core.Probe, error) {
		if !mc.CanRequest(ctx) {
			return nil, fmt.Errorf("budget")
		}
		v := mc.EncodePayload(val)
		u := mc.NextPathVariant(p.u)
		if p.post {
			form := url.Values{}
			for k, vs := range p.fields {
				form[k] = vs
			}
			form.Set(p.name, v)
			if mc.Settings.ParamPollution {
				form.Add(p.name, "1")
			}
			return mc.FetchScopedForm(ctx, u, form)
		}
		if mc.Settings.ParamPollution {
			return mc.FetchScoped(ctx, setParamHPP(u, p.name, "1", v))
		}
		return mc.FetchScoped(ctx, setParam(u, p.name, v))
	}

	baseline, err := mc.Baseline(p.u+"|"+p.name+"|1", func() (*core.Probe, error) { return get("1") })
	if err != nil {
		return nil
	}
	// noise-aware comparisons: mask the target's own churn, slide the
	// boolean thresholds with the measured variance
	norm := func(b string) string {
		var dyn []string
		if mc.Shared != nil && mc.Shared.Brain() != nil {
			dyn = mc.Shared.Brain().Noise.DynamicTokens
		}
		return detection.SemanticNormalize(b, dyn)
	}
	simThreshold := 0.55 - variance // true-response must still look like baseline
	if simThreshold < 0.30 {
		simThreshold = 0.30
	}
	diffThreshold := 0.3 + variance // false must differ by more than the target's own churn

	// 0. Character survival: one canary probe records what the server lets
	//    through. Quote marks that were stripped or encoded cannot break
	//    SQL, so the error/boolean rounds use only surviving candidates —
	//    and when NO quote survives, a numeric boolean pair runs instead
	//    (no quotes required at all).
	baseRegion, _ := get("rmwsqli")
	survived, stripped, encoded := detection.CharSurvivalDiff("", baseline.Body, detection.CharCanary, "rmwsqli")
	filterKnown := false
	if mc.CanRequest(ctx) {
		// the canary carries raw %/#/spaces: always-encode setter, never
		// setParam's pre-encoded heuristic
		var canaryResp *core.Probe
		var cerr error
		if p.post {
			form := url.Values{}
			for k, vs := range p.fields {
				form[k] = vs
			}
			form.Set(p.name, detection.CharCanary+"rmwsqli")
			canaryResp, cerr = mc.FetchScopedForm(ctx, mc.NextPathVariant(p.u), form)
		} else {
			canaryResp, cerr = mc.FetchScoped(ctx, setParamAlways(mc.NextPathVariant(p.u), p.name, detection.CharCanary+"rmwsqli"))
		}
		if cerr == nil && canaryResp != nil && strings.Contains(canaryResp.Body, "rmwsqli") {
			filterKnown = true
			survived, stripped, encoded = detection.CharSurvivalDiff(baselineBodyForDiff(baseRegion), canaryResp.Body, detection.CharCanary, "rmwsqli")
		}
	}
	fpKey := p.u + "|" + p.name
	if mc.Shared != nil && mc.Shared.Brain() != nil {
		mc.Shared.Brain().SetFilter(core.FilterProfile{
			Key: fpKey, Survived: survived, Stripped: stripped,
			Encoded: encToStringMap(encoded),
		})
	}
	hasQuote := func(c byte) bool { return strings.IndexByte(survived, c) >= 0 }
	var marks []string
	for _, m := range []string{"'", "\"", "`"} {
		if !filterKnown || hasQuote(m[0]) {
			marks = append(marks, m)
		}
	}
	if !filterKnown {
		brain.Reason(mc, "belief", fmt.Sprintf("injection: %s %q — canary not reflected (error-only page), filter unknown — trying all quote candidates", p.u, p.name))
	} else if len(marks) < 3 {
		brain.Reason(mc, "belief", fmt.Sprintf("injection: %s %q character survival — raw: %q · stripped: %q · encoded: %d — %d quote candidate(s) left for breakout attempts", p.u, p.name, survived, stripped, len(encoded), len(marks)))
	}

	// 1. Error-based: surviving quote marks only; the
	//    fingerprint names the engine for the evidence chain.
	for _, mark := range marks {
		resp, err := get(mark)
		if err != nil {
			return nil
		}
		noteWAF(mc, resp)
		dbErr := detection.FingerprintDBError(resp.Body)
		if dbErr != nil && detection.FingerprintDBError(baseline.Body) == nil {
			payloadURL := setParam(p.u, p.name, mark)
			brain.Reason(mc, "conclusion", fmt.Sprintf("injection: %s %q — %s error fingerprint on %q payload (baseline clean): %s", p.u, p.name, dbErr.Engine, mark, dbErr.Snippet))
			return mc.AddFinding(ctx, &core.Candidate{
				Title:    fmt.Sprintf("SQL injection (error-based, %s) — %s", dbErr.Engine, p.name),
				Severity: core.SevCritical,
				Asset:    p.u, URL: payloadURL, Kind: "sqli-error:" + p.name,
				Description: "A single " + mark + " triggered a " + dbErr.Engine + " database error not present in the normal response, indicating unescaped input reaches SQL. Server said: " + dbErr.Snippet,
				Remediation: "Use parameterized queries; never interpolate user input into SQL.",
				Prior:       0.85,
				Baseline:    baseline, Payload: resp,
				// v4 W1.2 (H-02): independent baseline re-fetch — a stale or
				// tampered cached baseline gets discarded by the pipeline
				RefetchBaseline: func(rctx context.Context) (*core.Probe, error) { return get("1") },
				Resend:          func(rctx context.Context) (*core.Probe, error) { return mc.FetchScoped(rctx, payloadURL) },
				Reasoning: []string{
					fmt.Sprintf("hypothesis: %s %q (role %s) may reach SQL unescaped", p.name, p.u, role),
					fmt.Sprintf("observation: %q payload produced a %s error the clean baseline does not contain", mark, dbErr.Engine),
					"conclusion: input breaks SQL syntax — engine fingerprint names the stack for exploitation and remediation",
				},
			})
		}
	}

	// 2. Boolean-based: true and false payloads must behave differently
	//    (by more than the target's own churn), true must resemble baseline,
	//    and the split must reproduce before the module asserts. When no
	//    quote survived the filter, a numeric pair runs instead.
	trueVal, falseVal := "' OR '1'='1", "' OR '1'='2"
	boolKind := "quoted"
	if len(marks) == 0 {
		trueVal, falseVal = "1 AND 1=1", "1 AND 1=2"
		boolKind = "numeric"
		brain.Reason(mc, "belief", fmt.Sprintf("injection: %s %q — no quote survived the filter, switching to numeric boolean oracle (1 AND 1=1 / 1 AND 1=2)", p.u, p.name))
	}
	trueResp, err := get(trueVal)
	if err != nil {
		return nil
	}
	falseResp, err := get(falseVal)
	if err != nil {
		return nil
	}
	trueSimBaseline := detection.Similarity(norm(trueResp.Body), norm(baseline.Body))
	trueFalseDiff := 1 - detection.Similarity(norm(trueResp.Body), norm(falseResp.Body))
	if trueSimBaseline > simThreshold && trueFalseDiff > diffThreshold && trueResp.Status == falseResp.Status {
		// confirm once more before asserting
		trueResp2, err1 := get(trueVal)
		falseResp2, err2 := get(falseVal)
		if err1 == nil && err2 == nil {
			diff2 := 1 - detection.Similarity(norm(trueResp2.Body), norm(falseResp2.Body))
			if diff2 > diffThreshold {
				payloadURL := setParam(p.u, p.name, trueVal)
				brain.Reason(mc, "conclusion", fmt.Sprintf("injection: %s %q — %s boolean split true/false differs (%.2f > %.2f), true matches baseline (%.2f), reproduced on round 2", p.u, p.name, boolKind, trueFalseDiff, diffThreshold, trueSimBaseline))
				return mc.AddFinding(ctx, &core.Candidate{
					Title:    fmt.Sprintf("SQL injection (boolean-based) — %s", p.name),
					Severity: core.SevCritical,
					Asset:    p.u, URL: payloadURL, Kind: "sqli-boolean:" + p.name,
					Description: "The server returns different content for a true vs false SQL condition (confirmed twice, beyond this target's own response noise), and the true response matches the normal page.",
					Remediation: "Use parameterized queries; never interpolate user input into SQL.",
					Baseline:    baseline, Payload: trueResp,
					// v4 W1.2 (H-02): independent baseline re-fetch
					RefetchBaseline: func(rctx context.Context) (*core.Probe, error) { return get("1") },
					Deterministic:   true, Prior: 0.85,
					Reasoning: []string{
						fmt.Sprintf("hypothesis: %s %q (role %s) may reach SQL unescaped", p.name, p.u, role),
						fmt.Sprintf("observation: %s boolean true/false bodies differ %.2f (threshold %.2f accounts for the target's %.2f noise), true matches baseline (%.2f)", boolKind, trueFalseDiff, diffThreshold, variance, trueSimBaseline),
						"conclusion: the condition executes server-side — boolean oracle confirmed on a second independent round",
					},
				})
			}
		}
	}

	// 3. Time-based: statistical baseline then repeated delay confirmation.
	//    Sort/order params get ORDER BY-shaped payloads; a jittery target
	//    (measured p95 far above p50) is skipped honestly.
	timePayloads := []string{
		fmt.Sprintf("1 AND (SELECT SLEEP(%d))", sleep),
		fmt.Sprintf("1' AND SLEEP(%d) AND 'a'='a", sleep),
		fmt.Sprintf("1; SELECT pg_sleep(%d)--", sleep),
		fmt.Sprintf("1 WAITFOR DELAY '0:0:%d'--", sleep),
	}
	if role == core.RoleSort {
		timePayloads = append(timePayloads,
			fmt.Sprintf("1,(SELECT SLEEP(%d))", sleep),
			fmt.Sprintf("(SELECT SLEEP(%d))", sleep),
		)
	}
	median, terr := in.baselineTiming(ctx, mc, p)
	if terr != nil {
		brain.Reason(mc, "suppressed", fmt.Sprintf("injection: %s %q - baseline timing samples failed (%v), skipping time-based probes honestly", p.u, p.name, terr))
		return nil
	}
	if median <= 0 || median > 2*time.Second {
		brain.Reason(mc, "suppressed", fmt.Sprintf("injection: %s %q - baseline timing unstable (%v), skipping time-based probes honestly", p.u, p.name, median))
		return nil
	}
	threshold := median + time.Duration(sleep)*time.Second*8/10
	for _, tp := range timePayloads {
		start := time.Now()
		resp, err := get(tp)
		if err != nil {
			return nil
		}
		first := time.Since(start)
		if first < threshold {
			continue
		}
		start = time.Now()
		_, err = get(tp)
		if err != nil {
			return nil
		}
		second := time.Since(start)
		if second < threshold {
			continue // not reproducible: skip
		}
		// dose-response gate: a REAL sleep oracle scales with the requested
		// dose — double the sleep constant and the delay must (roughly)
		// double. Network noise delays a request the same amount regardless
		// of the payload (seen live against a static chunk: "delays" of
		// 14.5s, 7.5s, then 47.5s on the same payload — CDN jitter under the
		// scan's own load, read as a time oracle).
		if n := sleepConstant(tp); n > 0 {
			start = time.Now()
			if _, derr := get(dosePayload(tp, 2*n)); derr != nil {
				return nil
			}
			dose := time.Since(start)
			base := (first.Seconds()+second.Seconds())/2 - median.Seconds()
			doseDelay := dose.Seconds() - median.Seconds()
			if base <= 0 || doseDelay < 1.5*base || doseDelay < 0.8*2*float64(n) {
				brain.Reason(mc, "suppressed", fmt.Sprintf(
					"injection: %s %q — delay %.2fs/%.2fs vs baseline %.2fs did NOT scale when the sleep dose doubled to %ds (%.2fs): network noise, not a time oracle",
					p.u, p.name, first.Seconds(), second.Seconds(), median.Seconds(), 2*n, dose.Seconds()))
				continue
			}
		}
		brain.Reason(mc, "conclusion", fmt.Sprintf("injection: %s %q — time-based delay %.2fs then %.2fs vs baseline %.2fs, dose-response confirmed on a doubled sleep", p.u, p.name, first.Seconds(), second.Seconds(), median.Seconds()))
		if err := mc.AddFinding(ctx, &core.Candidate{
			Title:    fmt.Sprintf("SQL injection (time-based) — %s", p.name),
			Severity: core.SevCritical,
			Asset:    p.u, URL: setParam(p.u, p.name, tp), Kind: "sqli-time:" + p.name,
			Description:   fmt.Sprintf("Response delayed %.2fs then %.2fs (baseline median %.2fs) by a sleep payload — input reaches a wait/exec path.", first.Seconds(), second.Seconds(), median.Seconds()),
			Remediation:   "Use parameterized queries; never interpolate user input into SQL.",
			Deterministic: true, Prior: 0.9,
			Baseline: &core.Probe{Status: baseline.Status, Body: fmt.Sprintf("baseline median %.2fs", median.Seconds())},
			Payload:  &core.Probe{Status: resp.Status, Body: fmt.Sprintf("delayed %.2fs, %.2fs", first.Seconds(), second.Seconds())},
			Reasoning: []string{
				fmt.Sprintf("hypothesis: %s %q (role %s) may reach SQL unescaped; baseline timing median %.2fs", p.name, p.u, role, median.Seconds()),
				fmt.Sprintf("observation: sleep payload delayed %.2fs then %.2fs (threshold %.2fs) — reproduced on an independent round", first.Seconds(), second.Seconds(), threshold.Seconds()),
				"conclusion: the delay is injected server-side and reproducible — time oracle confirmed",
			},
		}); err != nil {
			return err
		}
	}
	return nil
}

func (in Injection) baselineTiming(ctx context.Context, mc *core.ModuleContext, p param) (time.Duration, error) {
	// three REAL fetches (the shared baseline cache would contribute a ~0
	// sample that drags the median down). Windows timer quantization can
	// measure a real sub-millisecond round trip as exactly 0 — such
	// samples are floored to 1ms so the median reflects a network round
	// trip, never a clock artifact.
	var samples []time.Duration
	for i := 0; i < 3; i++ {
		start := time.Now()
		if _, err := mc.FetchScoped(ctx, setParam(p.u, p.name, "1")); err != nil {
			return 0, fmt.Errorf("sample %d fetch: %w", i, err)
		}
		d := time.Since(start)
		if d <= 0 {
			d = time.Millisecond
		}
		samples = append(samples, d)
	}
	sort.Slice(samples, func(i, j int) bool { return samples[i] < samples[j] })
	return samples[1], nil
}
