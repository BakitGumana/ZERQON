package scraper

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	"github.com/IloveSinigang666/zerqon/internal/core"
)

// SchemaField is one key of the first record a readable API path returned.
type SchemaField struct {
	Name    string `json:"name"`
	Type    string `json:"type"`    // string | number | bool | array | object | null
	Example string `json:"example"` // truncated value
}

// Schema captures the shape of an entity collection from its first record
// (methodology Step 8). GET-based oracles only — no write probes are ever
// sent to discover it.
type Schema struct {
	Fields   []SchemaField `json:"fields,omitempty"`
	IsSample bool          `json:"is_sample,omitempty"` // framework is_sample column seen
	Sample   string        `json:"sample,omitempty"`    // first record, truncated (2 KB)
}

// WriteProbe is a PLAN, not an action: what the operator would fire in the
// Repeater to test the write boundary (the empty-POST schema oracle). The
// scraper never executes it — the GET-only ceiling is absolute.
type WriteProbe struct {
	Method       string `json:"method"`
	Body         string `json:"body"`
	Expect       string `json:"expect"`
	Risk         string `json:"risk"`
	TargetSample string `json:"target_sample,omitempty"` // an is_sample row, when one was seen
}

// APIPath is the record for one same-host API candidate.
type APIPath struct {
	Path      string      `json:"path"`
	Code      int         `json:"code"`
	Anon      string      `json:"anon"`              // 200-data | 200-empty | 401 | 403 | 404 | not-json | err
	Verdict   string      `json:"verdict,omitempty"` // OPEN | GATED | ABSENT | SOFT_404 | THROTTLED | ERROR
	Authed    string      `json:"authed,omitempty"`
	Schema    *Schema     `json:"schema,omitempty"`
	Count     *int64      `json:"count,omitempty"` // /count oracle (base44 grammar)
	Params    []string    `json:"params_confirmed,omitempty"`
	Allow     string      `json:"allow,omitempty"` // OPTIONS Allow header (opt-in probe)
	ProbePlan *WriteProbe `json:"write_probe,omitempty"`
}

// status taxonomy values.
const (
	stData    = "200-data"
	stEmpty   = "200-empty"
	stNotJSON = "not-json"
	stErr     = "err"
)

// stageAPIs walks same-host API candidates: one GET per path, status
// taxonomy + reconn verdict, schema capture from the first record, tiny
// param probes, the anon-vs-authed permission map, the opt-in OPTIONS
// probe, and — never executed — the write-probe plan. Returns the walked
// paths for the dump stage.
func (r *Run) stageAPIs(candidates []string, fingerprint string) []*APIPath {
	r.setStage("apis")
	if len(candidates) == 0 {
		return nil
	}

	// dedupe + resolve + same-host filter + cap; head-intel prefixes join
	// the candidate pool (the beacon that names the live /api/ mount)
	base := mustURL(r.target)
	seen := map[string]bool{}
	var paths []*url.URL
	candidates = append(candidates, r.headPrefixesSnapshot()...)
	for _, c := range candidates {
		if len(paths) >= maxAPIPaths {
			break
		}
		u := sameHostURL(base, c)
		if u == nil || seen[u.String()] {
			continue
		}
		seen[u.String()] = true
		paths = append(paths, u)
	}

	// anonymous walk first (anonClient never carries the session)
	results := make([]*APIPath, 0, len(paths))
	paramBudget := maxParamProbes
	for _, u := range paths {
		if r.ctx.Err() != nil {
			return results
		}
		r.setCurrent(u.String())
		ap := &APIPath{Path: u.Path}
		if u.RawQuery != "" {
			ap.Path += "?" + u.RawQuery
		}
		probe, err := r.anonClient.Get(r.ctx, u.String(), r.acceptJSON())
		if err != nil {
			ap.Anon = stErr
		} else {
			ap.Code = probe.Status
			ap.Anon = statusWord(probe.Status, probe.Body)
			ap.Verdict = verdict(probe.Status, probe.Headers.Get("Content-Type"), ap.Anon)
			if ap.Anon == stData || ap.Anon == stEmpty {
				ap.Schema = schemaFromRecord(probe.Body)
			}
			// param probes only on readable collections
			if ap.Anon == stData && r.opts.ProbeParams {
				ap.Params = r.probeParams(u, probe.Body, &paramBudget)
			}
			if r.opts.ProbeOpts {
				ap.Allow = r.optionsProbe(u)
			}
		}
		attachProbePlan(ap, fingerprint)
		results = append(results, ap)
		r.mu.Lock()
		r.stat.APIPathsDone++
		r.mu.Unlock()
		_ = r.store.SaveScrapeItem(r.id, "apipath", ap.Path, mustJSON(ap))
	}

	// permission map: re-walk gated paths WITH the session (client carries
	// the cookie; bearer rides the headers). The flip 401→200 is the map.
	if !r.hasAuth() {
		return results
	}
	for _, ap := range results {
		if r.ctx.Err() != nil {
			return results
		}
		if ap.Anon != "401" && ap.Anon != "403" {
			continue
		}
		u := sameHostURL(base, ap.Path)
		if u == nil {
			continue
		}
		r.setCurrent(u.String())
		probe, err := r.authedGet(u)
		if err != nil {
			ap.Authed = stErr
		} else {
			ap.Authed = statusWord(probe.Status, probe.Body)
			if ap.Authed == stData && ap.Schema == nil {
				ap.Schema = schemaFromRecord(probe.Body)
			}
		}
		_ = r.store.SaveScrapeItem(r.id, "apipath", ap.Path, mustJSON(ap))
	}
	return results
}

// attachProbePlan emits the write-probe PLAN for writable-looking paths.
// This is the Step-10 resolution: the operator gets the exact empty-POST
// the methodology describes — prefilled into the Repeater — and the
// scraper itself stays read-only, always.
func attachProbePlan(ap *APIPath, fingerprint string) {
	writable := ap.Anon == stData || ap.Anon == stEmpty || ap.Anon == "401" || ap.Anon == "403"
	if !writable {
		return
	}
	looksAPI := fingerprint != "" || strings.Contains(ap.Path, "/api/") || strings.Contains(ap.Path, "/entities/")
	if !looksAPI {
		return
	}
	ap.ProbePlan = &WriteProbe{
		Method: "POST",
		Body:   "{}",
		Expect: "4xx validation error enumerating required fields (the cheapest schema oracle); a 2xx means writes are open — stop and reassess scope",
		Risk:   "state-changing: creates real records. Run only with written authorization, prefer is_sample rows, delete your probes.",
	}
	if ap.Schema != nil && ap.Schema.IsSample {
		ap.ProbePlan.TargetSample = "an is_sample=true row was captured — probe that instead of production data"
	}
}

// probeParams tests limit/skip/sort/fields one at a time on a readable
// path. A variant whose body differs from the base response proves a real
// query layer. Hard caps: maxParamsPerPth per path, budget overall.
func (r *Run) probeParams(u *url.URL, baseBody string, budget *int) []string {
	variants := []struct{ key, val string }{
		{"limit", "1"},
		{"skip", "1"},
		{"offset", "1"},
		{"sort", "-created_date"},
		{"fields", "__rmw_probe__"},
	}
	var confirmed []string
	for _, v := range variants {
		if *budget <= 0 || len(confirmed) >= maxParamsPerPth || r.ctx.Err() != nil {
			break
		}
		*budget--
		vu := *u
		q := vu.Query()
		q.Set(v.key, v.val)
		vu.RawQuery = q.Encode()
		probe, err := r.anonClient.Get(r.ctx, vu.String(), r.acceptJSON())
		if err != nil {
			continue
		}
		if probe.Status == 200 && probe.Body != baseBody {
			confirmed = append(confirmed, v.key)
		}
	}
	return confirmed
}

// optionsProbe sends one OPTIONS (non-mutating, opt-in) and returns the
// Allow header.
func (r *Run) optionsProbe(u *url.URL) string {
	if r.ctx.Err() != nil {
		return ""
	}
	probe, err := r.client.Do(r.ctx, "OPTIONS", u.String(), nil, r.acceptJSON())
	if err != nil {
		return ""
	}
	return probe.Headers.Get("Allow")
}

// authedGet re-fetches a gated path with the operator's session: the main
// client carries the configured cookie, bearer rides the headers.
func (r *Run) authedGet(u *url.URL) (*core.Probe, error) {
	h := r.acceptJSON()
	if r.bearer != "" {
		h["Authorization"] = "Bearer " + r.bearer
	}
	return r.client.Get(r.ctx, u.String(), h)
}

// acceptJSON is the header set for API probes.
func (r *Run) acceptJSON() map[string]string {
	return map[string]string{"Accept": "application/json"}
}

// hasAuth reports whether a session (cookie or bearer) is configured.
func (r *Run) hasAuth() bool {
	return r.authCookie != "" || r.bearer != ""
}

// statusWord maps a status code + body into the taxonomy.
func statusWord(code int, body string) string {
	switch {
	case code == 401:
		return "401"
	case code == 403:
		return "403"
	case code == 404:
		return "404"
	case code == 429:
		return "429"
	case code == 200:
		return wordFor200(body)
	default:
		return stErr
	}
}

// wordFor200 distinguishes readable-with-rows from readable-but-empty
// (the split that matters: 200 [] proves the route; RLS may hide rows).
func wordFor200(body string) string {
	var v any
	if err := json.Unmarshal([]byte(body), &v); err != nil {
		return stNotJSON
	}
	switch t := v.(type) {
	case []any:
		if len(t) == 0 {
			return stEmpty
		}
		return stData
	case map[string]any:
		if len(t) == 0 {
			return stEmpty
		}
		return stData
	default:
		return stData
	}
}

// schemaFromRecord walks the first record of a readable collection.
func schemaFromRecord(body string) *Schema {
	var rec map[string]any
	var arr []any
	if err := json.Unmarshal([]byte(body), &arr); err == nil {
		if len(arr) == 0 {
			return nil
		}
		rec, _ = arr[0].(map[string]any)
	} else {
		if err := json.Unmarshal([]byte(body), &rec); err != nil {
			return nil
		}
	}
	if rec == nil {
		return nil
	}
	sc := &Schema{}
	for k, v := range rec {
		sc.Fields = append(sc.Fields, SchemaField{Name: k, Type: jsonType(v), Example: truncate(fmt.Sprint(v), 80)})
		if k == "is_sample" {
			if b, ok := v.(bool); ok && b {
				sc.IsSample = true
			}
		}
	}
	if b, err := json.Marshal(rec); err == nil {
		sc.Sample = truncate(string(b), 2048)
	}
	return sc
}

func jsonType(v any) string {
	switch v.(type) {
	case string:
		return "string"
	case float64:
		return "number"
	case bool:
		return "bool"
	case []any:
		return "array"
	case map[string]any:
		return "object"
	default:
		return "null"
	}
}
