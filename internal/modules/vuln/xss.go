package vuln

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"golang.org/x/sync/errgroup"

	"github.com/IloveSinigang666/zerqon/internal/brain"
	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/detection"
)

// XSS probes discovered parameters for reflected cross-site scripting,
// context-aware: it classifies WHERE the marker reflects (script block,
// HTML attribute, or raw HTML body), sends the breakout payload that fits
// that context, and tries lowercase/evasion variants when the first probe
// is stripped. Findings record the context in the description.
type XSS struct{}

func (XSS) Name() string       { return "xss" }
func (XSS) MinMode() core.Mode { return core.ModeActive }

// xssMarker is unique enough to trace in a response.
const xssMarker = "rmwx9y2q"

// markerProbe uses quotes/parens but NO angle brackets, so the reflected
// marker does not destroy the surrounding tag context we want to classify.
const markerProbe = `'"()+=` + xssMarker

// classifyContext reports where the marker reflects: "script" (inside a
// <script> block), "url" (inside an href/src/action attribute - a
// javascript: or breakout there behaves differently), "attribute" (inside
// some other open tag), or "html" (raw body).
func classifyContext(body string) string {
	lower := strings.ToLower(body)
	i := strings.Index(lower, xssMarker)
	if i < 0 {
		return ""
	}
	before := lower[:i]

	scriptOpen := strings.LastIndex(before, "<script")
	if scriptOpen >= 0 && !strings.Contains(before[scriptOpen:i], "</script") {
		return "script"
	}
	lastTag := strings.LastIndex(before, "<")
	lastClose := strings.LastIndex(before, ">")
	if lastTag >= 0 && lastClose < lastTag {
		// inside an open tag: if the marker sits in the (still unclosed)
		// value of a URL-bearing attribute, the value is consumed as a
		// link, not as markup - a different breakout family applies
		if lastUnclosedAttrIsURL(before[lastTag:i]) {
			return "url"
		}
		return "attribute"
	}
	return "html"
}

// unclosedAttrRe matches the LAST attribute assignment that is still open
// at the end of the tag text (i.e. the one the marker reflects into):
// `href="...` (unclosed quote) or `href=x` (unquoted value at the end).
var unclosedAttrRe = regexp.MustCompile(`(?i)([a-z:.-]+)\s*=\s*(?:"[^"]*|'[^']*|[^\s>]*)$`)

// lastUnclosedAttrIsURL reports whether the attribute the marker is inside
// consumes values as URLs.
func lastUnclosedAttrIsURL(tagText string) bool {
	m := unclosedAttrRe.FindStringSubmatch(tagText)
	if m == nil {
		return false
	}
	switch strings.ToLower(m[1]) {
	case "href", "src", "action", "formaction", "xlink:href", "data":
		return true
	}
	return false
}

// breakoutFor returns the executable payload for a reflection context.
func breakoutFor(context string) string {
	switch context {
	case "script":
		return `</script><img src=x onerror=` + xssMarker + `>`
	case "url":
		return `javascript:` + xssMarker + `//`
	case "attribute":
		return `"><img src=x onerror=` + xssMarker + `>`
	default:
		return `<img src=x onerror=` + xssMarker + `>`
	}
}

// priorFor reflects how directly each context executes: script breakouts
// run on page load; html/attribute need a victim to open a crafted link;
// url-context javascript: needs a click.
func priorFor(context string) float64 {
	switch context {
	case "script":
		return 0.9
	case "attribute":
		return 0.85
	case "url":
		return 0.75
	default:
		return 0.8
	}
}

// encToStringMap converts byte→string for JSON storage.
func encToStringMap(m map[byte]string) map[string]string {
	out := map[string]string{}
	for c, enc := range m {
		out[string(c)] = enc
	}
	return out
}

// adaptiveVariants constructs breakout candidates from the OBSERVED filter
// profile instead of a fixed list - the mutation half of the adaptive
// loop. Each variant uses only characters the server let through, in the
// order a human would try them.
func adaptiveVariants(ctx, survived, stripped, marker string) []string {
	has := func(c byte) bool { return strings.IndexByte(survived, c) >= 0 }
	var out []string
	switch ctx {
	case "script":
		// script-string breakout needs < and / to close the block...
		if has('<') && has('/') {
			out = append(out, "</script><img src=x onerror="+marker+">")
		}
		// ...or any surviving quote to break out of the JS string
		for _, q := range []string{"'", "\"", "`"} {
			if has(q[0]) {
				out = append(out, q+";"+marker+"//")
			}
		}
	case "attribute":
		if has('"') {
			out = append(out, `"><img src=x onerror=`+marker+`>`)
		}
		if has('\'') {
			out = append(out, `' onmouseover=`+marker+` x='`)
		}
		if has('`') {
			out = append(out, "`><img src=x onerror="+marker+">`")
		}
		if !has(' ') && has('/') && has('<') {
			// spaces stripped but markup survives: /**/ replaces them
			out = append(out, `"><img/**/src=x/**/onerror=`+marker+`>`)
		}
	case "url":
		if has(':') {
			out = append(out, "javascript:"+marker+"//", "JaVaScRiPt:"+marker+"//")
		}
		if has('"') {
			out = append(out, `"><img src=x onerror=`+marker+`>`)
		}
	default: // html
		if has('<') {
			if has('>') {
				out = append(out, `<img src=x onerror=`+marker+`>`, `<svg onload=`+marker+`>`)
			} else {
				// > stripped: browsers still execute an unclosed tag
				out = append(out, `<img src=x onerror=`+marker)
			}
		}
		if has('/') && has('<') && !has(' ') {
			out = append(out, `<svg/**/onload=`+marker+`>`)
		}
	}
	return out
}

// evasionVariants are second-round shapes for filters that strip the plain
// breakout: mixed-case handlers and alternative tags.
func evasionVariants(context string) []string {
	switch context {
	case "attribute":
		return []string{
			`"><sVg OnLoAd=` + xssMarker + `>`,
			`' onmouseover=` + xssMarker + ` x="`,
			`"><img src=x OnErRoR=` + xssMarker + `>`,
		}
	case "url":
		return []string{
			`JaVaScRiPt:` + xssMarker + `//`,
			`"><img src=x onerror=` + xssMarker + `>`,
			`data:text/html;base64,PHNjcmlwdD4=`,
		}
	case "script":
		return []string{
			`</sCrIpT><sVg OnLoAd=` + xssMarker + `>`,
			`</script><img src=x OnErRoR=` + xssMarker + `>`,
		}
	default:
		return []string{
			`<sVg OnLoAd=` + xssMarker + `>`,
			`<img src=x OnErRoR=` + xssMarker + `>`,
			`<iframe src=javascript:` + xssMarker + `>`,
		}
	}
}

// reflectedRaw reports whether the breakout appears unescaped in the body.
// An HTML-escaped reflection renders as <img…, never raw <img.
func reflectedRaw(body string, breakout string) bool {
	return strings.Contains(body, breakout)
}

func (XSS) Run(ctx context.Context, mc *core.ModuleContext) error {
	targets := xssTargets(mc)
	// token-role params are never injection points for script either:
	// csrf/session values do not reach markup, probing them burns budget
	skipped := 0
	var kept []xssParam
	for _, p := range targets {
		if mc.Shared != nil && mc.Shared.Brain() != nil && mc.Shared.Brain().RoleFor(p.u, p.name) == core.RoleToken {
			skipped++
			continue
		}
		kept = append(kept, p)
	}
	if skipped > 0 {
		brain.Reason(mc, "hypothesis", fmt.Sprintf("xss: skipped %d token-like parameters (csrf/session/nonce)", skipped))
	}
	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(mc.Settings.Concurrency)
	for _, p := range kept {
		p := p
		g.Go(func() error { return xssProbe(gctx, mc, p) })
	}
	return g.Wait()
}

type xssParam struct {
	u      string
	name   string
	post   bool       // probe via POST form body instead of GET query
	fields url.Values // other form fields to echo on every POST
}

func xssTargets(mc *core.ModuleContext) []xssParam {
	var out []xssParam
	seen := map[string]bool{}
	for u, names := range mc.Shared.Params() {
		for _, n := range names {
			key := u + "|" + n
			if !seen[key] {
				seen[key] = true
				out = append(out, xssParam{u: u, name: n})
			}
		}
	}
	// POST forms discovered by the crawler are high-signal targets too
	for action, fields := range mc.Shared.Forms() {
		if len(fields) > 0 {
			out = append(out, xssParam{u: action, name: fields[0], post: true, fields: formFields(fields)})
		}
	}
	if len(out) == 0 {
		base, err := core.BaseURL(mc.Settings.Target)
		if err == nil {
			out = []xssParam{{u: base, name: "q"}, {u: base, name: "search"}}
		}
	}
	// high-signal params first; shrink further when the budget is tight
	if left := mc.BudgetLeft(); left > 0 && left < int64(150) {
		if len(out) > 20 {
			out = out[:20]
		}
	}
	if len(out) > 40 {
		out = out[:40]
	}
	sort.Slice(out, func(i, j int) bool {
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

func formFields(fields []string) url.Values {
	fv := url.Values{}
	for _, other := range fields[1:] {
		fv.Set(other, "1")
	}
	return fv
}

func xssProbe(ctx context.Context, mc *core.ModuleContext, p xssParam) error {
	send := func(val string) (*core.Probe, error) {
		if !mc.CanRequest(ctx) {
			return nil, fmt.Errorf("budget")
		}
		if p.post {
			form := url.Values{}
			for k, vs := range p.fields {
				form[k] = vs
			}
			form.Set(p.name, val)
			return mc.FetchScopedForm(ctx, p.u, form)
		}
		return mc.FetchScoped(ctx, setParamX(mc.NextPathVariant(p.u), p.name, val))
	}

	baseline, err := mc.Baseline(p.u+"|"+p.name+"|xss", func() (*core.Probe, error) {
		return send("1")
	})
	if err != nil {
		return nil
	}

	// 1. Context discovery: a marker-only probe (no angle brackets) reveals
	//    where the parameter reflects, without wasting breakout attempts.
	resp, err := send(markerProbe)
	if err != nil {
		return nil
	}
	noteWAF(mc, resp)
	ctxName := classifyContext(resp.Body)
	if ctxName == "" {
		brain.Reason(mc, "suppressed", fmt.Sprintf("xss: %s %q - marker did not reflect unencoded anywhere (output-escaped), parameter is safe for reflection", p.u, p.name))
		return nil
	}

	// 1b. Character survival diff: a marker-only probe (baseline region)
	//     followed by the full canary alphabet - only what the canary
	//     INTRODUCED counts, so the page's own markup never pollutes the
	//     profile.
	baseRegion, err := send(xssMarker)
	if err != nil {
		return nil
	}
	// the canary carries raw %/#/spaces: always-encode setter, never
	// setParam's pre-encoded heuristic (POST forms encode correctly already)
	var canaryResp *core.Probe
	if p.post {
		form := url.Values{}
		for k, vs := range p.fields {
			form[k] = vs
		}
		form.Set(p.name, detection.CharCanary+xssMarker)
		canaryResp, err = mc.FetchScopedForm(ctx, p.u, form)
	} else {
		canaryResp, err = mc.FetchScoped(ctx, setParamAlways(mc.NextPathVariant(p.u), p.name, detection.CharCanary+xssMarker))
	}
	if err != nil {
		return nil
	}
	survived, stripped, encoded := detection.CharSurvivalDiff(baseRegion.Body, canaryResp.Body, detection.CharCanary, xssMarker)
	filterKnown := strings.Contains(canaryResp.Body, xssMarker)
	fpKey := p.u + "|" + p.name
	if mc.Shared != nil && mc.Shared.Brain() != nil {
		mc.Shared.Brain().SetFilter(core.FilterProfile{
			Key: fpKey, Survived: survived, Stripped: stripped,
			Encoded: encToStringMap(encoded),
		})
	}
	brain.Reason(mc, "belief", fmt.Sprintf("xss: %s %q character survival - raw: %q · stripped: %q · encoded: %d - payloads adapted to this filter", p.u, p.name, survived, stripped, len(encoded)))
	brain.Reason(mc, "hypothesis", fmt.Sprintf("xss: %s %q reflects into %s context - variants constructed from the observed filter", p.u, p.name, ctxName))

	// 2. Context breakout + evasion rounds until the canary reflects raw.
	breakout := breakoutFor(ctxName)
	variants := adaptiveVariants(ctxName, survived, stripped, xssMarker)
	if len(variants) == 0 || !filterKnown {
		variants = append([]string{breakout}, evasionVariants(ctxName)...)
	}
	for _, v := range variants {
		if !mc.CanRequest(ctx) {
			return nil
		}
		v = mc.EncodePayload(v)
		resp2, err := send(v)
		if err != nil {
			return nil
		}
		noteWAF(mc, resp2)
		if !reflectedRaw(resp2.Body, v) {
			continue
		}
		probeURL := setParamX(p.u, p.name, v)
		brain.Reason(mc, "conclusion", fmt.Sprintf("xss: %s %q - breakout %q reflects RAW in %s context (variant round %d), executes in a victim's browser", p.u, p.name, breakout, ctxName, 1))
		if err := mc.AddFinding(ctx, &core.Candidate{
			Title:    fmt.Sprintf("Reflected XSS (%s context) - %s", ctxName, p.name),
			Severity: core.SevHigh,
			Asset:    p.u, URL: probeURL, Kind: "xss-reflected:" + p.name,
			Description: fmt.Sprintf("The %s parameter reflects into a %s context and the context breakout (%s) is returned unescaped - a crafted link executes script in a victim's browser. Marker: %s.", p.name, ctxName, breakout, xssMarker),
			Remediation: "HTML-escape user input on output and use contextual auto-escaping templates.",
			Prior:       priorFor(ctxName),
			Baseline:    baseline, Payload: resp2,
			// v4 W1.2 (H-02): independent baseline re-fetch
			RefetchBaseline: func(rctx context.Context) (*core.Probe, error) { return send("1") },
			Resend:          func(rctx context.Context) (*core.Probe, error) { return send(v) },
			Reasoning: []string{
				fmt.Sprintf("hypothesis: marker probe showed %s reflection into %s context", p.name, ctxName),
				fmt.Sprintf("observation: context breakout %q reflects raw (unescaped)", breakout),
				"conclusion: a crafted link executes script in a victim's browser - context-appropriate payload confirmed raw",
			},
		}); err != nil {
			return err
		}
		return nil // one finding per parameter
	}
	brain.Reason(mc, "suppressed", fmt.Sprintf("xss: %s %q - every breakout variant for %s context was escaped/filtered, no raw reflection", p.u, p.name, ctxName))
	return nil
}

func setParamX(rawURL, name, value string) string {
	return setParam(rawURL, name, value)
}
