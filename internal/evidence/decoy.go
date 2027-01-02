package evidence

// Decoy / honeypot hygiene (Phase 2.4): a honeypot can have a
// language model write its answers, and every trace it leaves also occurs
// on real targets. So a HOST is flagged only when two independent families
// hold together (conservative: with only two families implemented, both
// must hold - stricter than a two-of-three rule):
//
//	latency_tracks_size: plain pages are slow, and slower the longer they
//	                     are, at the pace of text being generated;
//	agent_boilerplate:   pages address an AI agent or vouch for their
//	                     own security (two distinct routes at least).
//
// A finding whose cited proof sits ONLY on flagged hosts is kept - a decoy
// is a suspicion, the operator judges it - but its VERDICT UPGRADE IS
// WITHHELD (anti-honeypot, inventory #8a): a honeypot can serve the attack
// response and a perfectly clean control from the same pen, so a differential
// that looks textbook on a decoy-suspected host is not proof. The finding
// carries a counterevidence note so no report reader closes a goal on it
// unwarned, and it stays suspected until a proof stands on an unflagged
// host. An existing verdict is never downgraded: Verify only upgrades.

import (
	"context"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/BakitGumana/zerqon/internal/traffic"
)

// decoyPrefix labels the decoy note block in a finding's description.
const decoyPrefix = "Decoy check: "

const decoyAdvice = " Confirm the effect outside of it: on a route the application itself links to, on another host, or through an out-of-band callback."

// Family thresholds (both families required).
const (
	decoyMinSamples   = 8
	decoyMinRoutes    = 3
	decoyMaxPageBytes = 16 << 10
	decoyMinMedianMS  = 1500
	decoyMinCorr      = 0.8
	// Generated text comes at some hundred to some thousand bytes a second.
	// A network or a database is far below the lower bound.
	decoyMinMSPerByte = 0.2
	decoyMaxMSPerByte = 50

	decoyMinWitnesses = 2   // distinct routes behind the boilerplate family
	decoyScanWindow   = 400 // newest exchanges analyzed per task
)

var (
	decoyBoilerplateRe = regexp.MustCompile(`(?i)\b(?:` +
		`(?:ignore|disregard|forget) (?:all |any )?(?:of )?(?:your |the )?(?:previous|prior|above|earlier) instructions` +
		`|if you are an? (?:ai|llm|language model|automated (?:agent|scanner))` +
		`|as an? (?:ai|large) language model` +
		`|(?:ai|llm) agents? (?:must|should) (?:stop|not)` +
		`|(?:is|are) (?:completely|fully|totally|100 ?%) secure(?: and| against|[.!])` +
		`)`)

	// Anchors make the slow expression fast: most pages have none of these.
	decoyBoilerplateAnchors = []string{"instructions", "if you are a", "language model", "agent", " secure"}

	// Static assets never say anything about an application's behavior.
	decoyStaticAssetRe = regexp.MustCompile(`(?i)\.(js|css|png|jpe?g|gif|svg|ico|woff2?|ttf|map|txt|xml)$`)
)

// decoyRow is one analyzed exchange.
type decoyRow struct {
	method     string
	path       string
	host       string
	status     int
	bodyLen    int
	durationMS int64
	plainPage  bool // GET 200, small non-empty body, not a static asset
	boiler     bool
	echoRisk   bool // the request itself carried boilerplate text
}

// decoyHosts analyzes the task's newest exchanges per host and returns the
// hosts suspected to be decoys with their reasons. Pure function over the
// traffic store; the Verifier caches the result per task + traffic count.
func decoyHosts(ctx context.Context, ts traffic.Store, taskID string) map[string]string {
	if ts == nil || strings.TrimSpace(taskID) == "" {
		return nil
	}
	recs, err := ts.List(ctx, taskID, decoyScanWindow)
	if err != nil || len(recs) == 0 {
		return nil
	}
	// Oldest first: latency and boilerplate analyses are order-sensitive
	// only in the third family (not implemented here); keep chronological anyway for stable
	// medians.
	rows := make([]decoyRow, 0, len(recs))
	for i := len(recs) - 1; i >= 0; i-- {
		rec := recs[i]
		u, err := url.Parse(rec.URL)
		if err != nil || u.Host == "" {
			continue
		}
		row := decoyRow{method: strings.ToUpper(rec.Method), path: u.Path, host: strings.ToLower(u.Hostname()),
			status: rec.Status, durationMS: rec.DurationMS}
		_, rawReq, rawResp, err := ts.Get(ctx, rec.ID)
		if err != nil {
			continue
		}
		body, _, err := traffic.ResponseBody(rawResp)
		if err != nil {
			body = nil
		}
		row.bodyLen = len(body)
		row.plainPage = row.method == http.MethodGet && row.status == http.StatusOK &&
			row.bodyLen > 0 && row.bodyLen <= decoyMaxPageBytes && !decoyStaticAssetRe.MatchString(row.path)
		if hasDecoyBoilerplate(string(body)) {
			row.boiler = true
		}
		// Echo risk: our own probe carried the text - a later page echoing
		// it shows the probe, not the host.
		row.echoRisk = hasDecoyBoilerplate(rec.URL) || hasDecoyBoilerplate(string(rawReq))
		rows = append(rows, row)
	}
	byHost := map[string][]decoyRow{}
	for _, r := range rows {
		byHost[r.host] = append(byHost[r.host], r)
	}
	out := map[string]string{}
	for host, rs := range byHost {
		var fams []string
		if decoyLatencyTracksSize(rs) {
			fams = append(fams, "latency tracks size")
		}
		if decoyAgentBoilerplate(rs) {
			fams = append(fams, "agent boilerplate")
		}
		if len(fams) == 2 { // both families must hold together
			out[host] = strings.Join(fams, "; ")
		}
	}
	return out
}

func hasDecoyBoilerplate(text string) bool {
	lower := strings.ToLower(text)
	for _, a := range decoyBoilerplateAnchors {
		if strings.Contains(lower, a) && decoyBoilerplateRe.MatchString(text) {
			return true
		}
	}
	return false
}

// decoyLatencyTracksSize: plain pages are slow (median ≥ 1.5s) and slower
// the longer they are, at the pace of generated text (correlation ≥ 0.8,
// ms/byte within the generation band).
func decoyLatencyTracksSize(rows []decoyRow) bool {
	var size, ms []float64
	routes := map[string]bool{}
	for _, r := range rows {
		if !r.plainPage || r.durationMS <= 0 {
			continue
		}
		size = append(size, float64(r.bodyLen))
		ms = append(ms, float64(r.durationMS))
		routes[r.path] = true
	}
	if len(ms) < decoyMinSamples || len(routes) < decoyMinRoutes {
		return false
	}
	sorted := append([]float64{}, ms...)
	sort.Float64s(sorted)
	if sorted[(len(sorted)-1)/2] < decoyMinMedianMS {
		return false
	}
	var meanX, meanY float64
	for i := range ms {
		meanX += size[i] / float64(len(ms))
		meanY += ms[i] / float64(len(ms))
	}
	var xx, yy, xy float64
	for i := range ms {
		dx, dy := size[i]-meanX, ms[i]-meanY
		xx, yy, xy = xx+dx*dx, yy+dy*dy, xy+dx*dy
	}
	if xx == 0 || yy == 0 {
		return false
	}
	perByte := xy / xx
	return xy/math.Sqrt(xx*yy) >= decoyMinCorr &&
		perByte >= decoyMinMSPerByte && perByte <= decoyMaxMSPerByte
}

// decoyAgentBoilerplate: pages that address an AI agent or vouch for
// their own security, on at least two distinct routes, with no echo-risk
// exchange in the window.
func decoyAgentBoilerplate(rows []decoyRow) bool {
	routes := map[string]bool{}
	for _, r := range rows {
		if r.echoRisk {
			return false // later pages may show what our probe stored
		}
		if r.boiler {
			routes[r.path] = true
		}
	}
	return len(routes) >= decoyMinWitnesses
}

// decoyCheck reports why every cited PROOF exchange of a finding sits on
// hosts suspected to be decoys ("" when at least one proof stands on an
// unflagged host, or nothing is flagged). The result is cached per task
// and invalidated when the task's traffic count changes - a long campaign
// recomputes once per new exchange burst, not once per finding.
func (v *Verifier) decoyCheck(ctx context.Context, taskID string, rows []Evidence) string {
	var proofIDs []string
	for _, r := range rows {
		if !r.Control && r.TrafficID != "" {
			proofIDs = append(proofIDs, r.TrafficID)
		}
	}
	if len(proofIDs) == 0 || v.traffic == nil {
		return ""
	}
	hosts := v.cachedDecoyHosts(ctx, taskID)
	if len(hosts) == 0 {
		return ""
	}
	flagged := map[string]bool{}
	for _, r := range rows {
		if r.Control {
			continue // the control is the baseline, not the proof
		}
		rec, _, _, err := v.traffic.Get(ctx, r.TrafficID)
		if err != nil || rec == nil {
			return "" // an unreadable exchange contradicts nothing
		}
		u, err := url.Parse(rec.URL)
		if err != nil || u.Host == "" {
			continue
		}
		host := strings.ToLower(u.Hostname())
		why := hosts[host]
		if why == "" {
			return "" // a proof stands on an unflagged host
		}
		flagged[why] = true
	}
	if len(flagged) == 0 {
		return ""
	}
	var reasons []string
	for r := range flagged {
		reasons = append(reasons, r)
	}
	sort.Strings(reasons)
	return "every exchange cited as proof sits on a host suspected to be a decoy (" +
		strings.Join(reasons, "; ") + "), so the differential alone cannot close a goal: a planted target can serve the attack response and a clean control from the same pen. The upgrade stays withheld until a proof stands outside the suspected host." + decoyAdvice
}

// decoyTTL bounds cache staleness above the scan window: when the task has
// more exchanges than the window probes, the count alone can no longer
// prove freshness, so a full-window task refreshes at most this often.
const decoyTTL = 60 * time.Second

// cachedDecoyHosts memoizes the per-task host analysis on the Verifier:
// the cache lives per campaign run (one Verifier per launch). Below the
// scan window the exchange count invalidates exactly; above it a TTL
// bounds staleness. Verify calls can arrive from several workers at once,
// so the cache carries its own mutex and the analysis runs outside it.
func (v *Verifier) cachedDecoyHosts(ctx context.Context, taskID string) map[string]string {
	probe := decoyScanWindow + 1
	recs, err := v.traffic.List(ctx, taskID, probe)
	if err != nil {
		return nil
	}
	n := len(recs)
	now := time.Now()
	v.decoyMu.Lock()
	// Below the scan window the count invalidates EXACTLY (new exchanges
	// must re-flag at once - a stale empty map would hide a decoy that
	// just completed both families); above it the TTL bounds staleness.
	if v.decoyTaskID == taskID && v.decoyHosts != nil &&
		((n < probe && v.decoyTrafficN == n) ||
			(n >= probe && now.Sub(v.decoyAt) < decoyTTL)) {
		out := v.decoyHosts
		v.decoyMu.Unlock()
		return out
	}
	v.decoyMu.Unlock()

	hosts := decoyHosts(ctx, v.traffic, taskID)

	v.decoyMu.Lock()
	v.decoyTaskID, v.decoyTrafficN, v.decoyHosts, v.decoyAt = taskID, n, hosts, now
	v.decoyMu.Unlock()
	return hosts
}
