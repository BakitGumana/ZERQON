package vuln

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/IloveSinigang666/roastmywebsite/internal/core"
	"github.com/IloveSinigang666/roastmywebsite/internal/detection"
)

// Injection probes discovered parameters for SQL injection using three
// techniques: error signatures, boolean differential, and time delay.
// All candidates go through the verification pipeline.
type Injection struct {
	SleepSeconds int // delay used by time-based payloads (default 4)
	MaxParams    int // cap on param/endpoint combinations (default 40)
}

func (Injection) Name() string       { return "injection" }
func (Injection) MinMode() core.Mode { return core.ModeActive }

type param struct {
	u      string
	name   string
	post   bool       // probe via POST form body instead of GET query
	fields url.Values // other form fields to echo on every POST
}

var sqlErrorSigs = []string{
	"you have an error in your sql syntax", "warning: mysql", "unclosed quotation mark",
	"quoted string not properly terminated", "mysql_fetch", "mysqli_", "sqlite3.",
	"sqlstate", "psql:", "pg_query", "syntax error at or near",
	"ora-[0-9]{5}", "ora-", "microsoft ole db provider", "odbc sql server driver",
	"sqlite_exception", "pdoexception", "unterminated",
}

var sigRe = regexp.MustCompile(`(?i)(` + strings.Join([]string{
	"you have an error in your sql syntax", "warning: mysql", "unclosed quotation mark",
	"quoted string not properly terminated", "mysql_fetch", "mysqli_", "sqlite3\\.",
	"sqlstate", "psql:", "pg_query", "syntax error at or near", "ora-\\d{5}",
	"microsoft ole db provider", "odbc sql server driver", "sqlite_exception",
	"pdoexception", "unterminated", "system\\.data\\.sqlclient",
}, "|") + `)`)

func (in Injection) Run(ctx context.Context, mc *core.ModuleContext) error {
	params := in.targets(mc)
	if len(params) == 0 {
		return nil
	}
	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(mc.Settings.Concurrency)
	for _, p := range params {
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
	for _, u := range keys {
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

	// 1. Error-based: quote, double-quote and backtick markers.
	for _, mark := range []string{"'", "\"", "`"} {
		resp, err := get(mark)
		if err != nil {
			return nil
		}
		noteWAF(mc, resp)
		if sigRe.MatchString(strings.ToLower(resp.Body)) && !sigRe.MatchString(strings.ToLower(baseline.Body)) {
			payloadURL := setParam(p.u, p.name, mark)
			return mc.AddFinding(ctx, &core.Candidate{
				Title:    fmt.Sprintf("SQL injection (error-based) — %s", p.name),
				Severity: core.SevCritical,
				Asset:    p.u, URL: payloadURL, Kind: "sqli-error:" + p.name,
				Description: "A single " + mark + " triggered a database error not present in the normal response, indicating unescaped input reaches SQL.",
				Remediation: "Use parameterized queries; never interpolate user input into SQL.",
				Prior:       0.85,
				Baseline:    baseline, Payload: resp,
				Resend: func(rctx context.Context) (*core.Probe, error) { return mc.FetchScoped(rctx, payloadURL) },
			})
		}
	}

	// 2. Boolean-based: true and false payloads must behave differently,
	//    true must resemble baseline, and the split must reproduce on a
	//    second round before the module asserts.
	trueResp, err := get("' OR '1'='1")
	if err != nil {
		return nil
	}
	falseResp, err := get("' OR '1'='2")
	if err != nil {
		return nil
	}
	trueSimBaseline := detection.Similarity(detection.Normalize(trueResp.Body), detection.Normalize(baseline.Body))
	trueFalseDiff := 1 - detection.Similarity(detection.Normalize(trueResp.Body), detection.Normalize(falseResp.Body))
	if trueSimBaseline > 0.55 && trueFalseDiff > 0.3 && trueResp.Status == falseResp.Status {
		// confirm once more before asserting
		trueResp2, err1 := get("' OR '1'='1")
		falseResp2, err2 := get("' OR '1'='2")
		if err1 == nil && err2 == nil {
			diff2 := 1 - detection.Similarity(detection.Normalize(trueResp2.Body), detection.Normalize(falseResp2.Body))
			if diff2 > 0.3 {
				payloadURL := setParam(p.u, p.name, "' OR '1'='1")
				return mc.AddFinding(ctx, &core.Candidate{
					Title:    fmt.Sprintf("SQL injection (boolean-based) — %s", p.name),
					Severity: core.SevCritical,
					Asset:    p.u, URL: payloadURL, Kind: "sqli-boolean:" + p.name,
					Description: "The server returns different content for a true vs false SQL condition (confirmed twice), and the true response matches the normal page.",
					Remediation: "Use parameterized queries; never interpolate user input into SQL.",
					Baseline:    baseline, Payload: trueResp,
					Deterministic: true, Prior: 0.85,
				})
			}
		}
	}

	// 3. Time-based: statistical baseline then repeated delay confirmation.
	timePayloads := []string{
		fmt.Sprintf("1 AND (SELECT SLEEP(%d))", sleep),
		fmt.Sprintf("1' AND SLEEP(%d) AND 'a'='a", sleep),
		fmt.Sprintf("1; SELECT pg_sleep(%d)--", sleep),
		fmt.Sprintf("1 WAITFOR DELAY '0:0:%d'--", sleep),
	}
	median := in.baselineTiming(ctx, mc, p)
	if median <= 0 || median > 2*time.Second {
		return nil // unstable server: skip honestly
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
		if err := mc.AddFinding(ctx, &core.Candidate{
			Title:    fmt.Sprintf("SQL injection (time-based) — %s", p.name),
			Severity: core.SevCritical,
			Asset:    p.u, URL: setParam(p.u, p.name, tp), Kind: "sqli-time:" + p.name,
			Description:   fmt.Sprintf("Response delayed %.2fs then %.2fs (baseline median %.2fs) by a sleep payload — input reaches a wait/exec path.", first.Seconds(), second.Seconds(), median.Seconds()),
			Remediation:   "Use parameterized queries; never interpolate user input into SQL.",
			Deterministic: true, Prior: 0.9,
			Baseline: &core.Probe{Status: baseline.Status, Body: fmt.Sprintf("baseline median %.2fs", median.Seconds())},
			Payload:  &core.Probe{Status: resp.Status, Body: fmt.Sprintf("delayed %.2fs, %.2fs", first.Seconds(), second.Seconds())},
		}); err != nil {
			return err
		}
	}
	return nil
}

func (in Injection) baselineTiming(ctx context.Context, mc *core.ModuleContext, p param) time.Duration {
	// the first sample reuses the shared baseline ("1") fetched earlier
	var samples []time.Duration
	for i := 0; i < 3; i++ {
		start := time.Now()
		if _, err := mc.Baseline(p.u+"|"+p.name+"|1", func() (*core.Probe, error) {
			return mc.FetchScoped(ctx, setParam(p.u, p.name, "1"))
		}); err != nil {
			return 0
		}
		if i > 0 {
			if _, err := mc.FetchScoped(ctx, setParam(p.u, p.name, "1")); err != nil {
				return 0
			}
		}
		samples = append(samples, time.Since(start))
	}
	sort.Slice(samples, func(i, j int) bool { return samples[i] < samples[j] })
	return samples[1]
}
