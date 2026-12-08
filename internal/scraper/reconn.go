package scraper

// The reconn methodology (G5 scraper v2): the parts the bundle/API walk did
// not cover — head intelligence, stack config probes, count-first sizing, a
// paginated dump of openly readable collections, and exposure findings.
//
// Ceiling unchanged: GET-only. Write probes remain Repeater plans.

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"github.com/google/uuid"

	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/httpclient"
)

// verdict vocabulary (reconn methodology): one label per API path that
// answers "can an anonymous client read this, does the route exist, or is
// it a router swallowing paths?"
const (
	vOpen       = "OPEN"
	vGated      = "GATED"
	vAbsent     = "ABSENT"
	vSoft404    = "SOFT_404"
	vThrottled  = "THROTTLED"
	vError      = "ERROR"
)

// verdict maps the status taxonomy word (+ content type for not-json) onto
// the vocabulary. GATED beats ABSENT: a 401/403 next to 404 siblings proves
// the route exists.
func verdict(code int, ctype, word string) string {
	switch word {
	case stData, stEmpty:
		return vOpen
	case "401", "403":
		return vGated
	case "404":
		return vAbsent
	case stNotJSON:
		if strings.Contains(ctype, "html") {
			return vSoft404 // the SPA router swallowed the path
		}
		return vOpen
	case "429":
		return vThrottled
	default:
		return vError
	}
}

// ---- head intelligence ----------------------------------------------------

var (
	// apiPrefixRe: same-origin API prefixes named in the page head or
	// inline state — analytics beacons are the classic leak
	// (/api/app-logs/{appId}/... names the live /api/ mount). No quote
	// anchor: the beacon rides template literals and concatenations too.
	apiPrefixRe = regexp.MustCompile(`/api/[A-Za-z0-9_\-./]{2,60}`)
)

// mineHeadIntel records app ids and API prefixes found in page HTML (the
// head and inline state): the base44 beacon /api/app-logs/{id}/... names the
// live API prefix, and the app id rides the SDK config. Called for every
// crawled HTML page, before the bundle walk can fail to find either.
func (r *Run) mineHeadIntel(body string) {
	if id := appIDFromContext(body); id != "" {
		r.addHeadID(id)
	}
	for _, m := range apiPrefixRe.FindAllString(body, 8) {
		p := strings.TrimSuffix(m, "/")
		if strings.Contains(p, "app-logs") || strings.Contains(p, "entities") ||
			strings.Contains(p, "public-settings") || strings.HasSuffix(p, "/api") {
			r.addHeadPrefix(p)
		}
	}
}

func (r *Run) addHeadID(id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, h := range r.headIDs {
		if h == id {
			return
		}
	}
	if len(r.headIDs) < 5 {
		r.headIDs = append(r.headIDs, id)
	}
}

func (r *Run) addHeadPrefix(p string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, h := range r.headPrefixes {
		if h == p {
			return
		}
	}
	if len(r.headPrefixes) < 8 {
		r.headPrefixes = append(r.headPrefixes, p)
	}
}

// headIDsSnapshot copies the ids mined from page heads.
func (r *Run) headIDsSnapshot() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.headIDs...)
}

// headPrefixesSnapshot copies the API prefixes mined from page heads.
func (r *Run) headPrefixesSnapshot() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.headPrefixes...)
}

// ---- stack config probes --------------------------------------------------

// publicSettingsRe extracts the config verdict from a base44 public-settings
// response: {"public_settings": "public_without_login" | "login_required"}.
var publicSettingsRe = regexp.MustCompile(`"public_settings"\s*:\s*"([a-z_]+)"`)

// resolveAppID returns the discovered BaaS app id: the bundle walk's result
// when it found one, else a page-head id (the beacon/appId-config source).
func (r *Run) resolveAppID() string {
	if r.appID != "" {
		return r.appID
	}
	for _, h := range r.headIDsSnapshot() {
		return h
	}
	return ""
}

// stageConfig probes the detected stack's configuration endpoint (the
// grammar's config oracle): for base44 that is public-settings by app id —
// one request that announces whether the whole dataset is readable without
// login.
func (r *Run) stageConfig(fingerprint, appID string) {
	g := grammarFor(fingerprint)
	if g == nil || g.configPath == nil || appID == "" || r.ctx.Err() != nil {
		return
	}
	r.setStage("config")
	u := mustURL(r.target)
	u.Path = g.configPath(appID)
	probe, err := r.anonClient.Get(r.ctx, u.String(), r.acceptJSON())
	if err != nil || probe.Status >= 400 {
		return
	}
	r.addBytes(int64(len(probe.Body)))
	settings := ""
	if g.configField != "" {
		var body map[string]any
		if json.Unmarshal([]byte(probe.Body), &body) == nil {
			if v, ok := body[g.configField].(string); ok {
				settings = v
			}
		}
	}
	rec := map[string]any{
		"app_id":     appID,
		"url":        u.String(),
		g.configField: settings,
		"body":       truncate(probe.Body, 400),
	}
	if settings == g.configOpenV {
		rec["verdict"] = "OPEN: the API serves data without login; the UI wall is cosmetic"
	}
	_ = r.store.SaveScrapeItem(r.id, "config", u.String(), mustJSON(rec))
}

// ---- count-first sizing ---------------------------------------------------

// countRe matches a JSON body that is a bare number (the /count shape).
var countRe = regexp.MustCompile(`^\s*(\d+)\s*$`)

// probeCount asks the grammar's count oracle for one entity collection:
// base44's {entitiesRoot}/count returns a bare number.
func (r *Run) probeCount(cl *httpclient.Client, entitiesURL string) (int64, bool) {
	cu := strings.TrimSuffix(entitiesURL, "/") + "/count"
	cu = strings.Replace(cu, "?limit=1/count", "/count?limit=1", 1)
	probe, err := cl.Get(r.ctx, cu, r.acceptJSON())
	if err != nil || probe.Status != 200 {
		return 0, false
	}
	if m := countRe.FindStringSubmatch(probe.Body); m != nil {
		return parseCount(m[1]), true
	}
	return 0, false
}

func parseCount(s string) int64 {
	var n int64
	for _, c := range s {
		if c < '0' || c > '9' {
			return n
		}
		n = n*10 + int64(c-'0')
	}
	return n
}

// entityName returns the last path segment of an entity collection URL
// (…/entities/Student?limit=1 → Student).
func entityName(path string) string {
	p := path
	if i := strings.Index(p, "?"); i >= 0 {
		p = p[:i]
	}
	p = strings.TrimSuffix(p, "/count")
	for _, sep := range []string{"/entities/", "/items/", "/collections/"} {
		if i := strings.LastIndex(p, sep); i >= 0 {
			return strings.TrimPrefix(p[i:], sep)
		}
	}
	if i := strings.LastIndex(p, "/"); i >= 0 {
		return p[i+1:]
	}
	return p
}

// ---- dump -----------------------------------------------------------------

// dumpPageLimit is the page size for dump walks (the methodology's "smaller
// pages beat large ones").
const dumpPageLimit = 200

// piiKeys are field names whose presence in an anonymously readable
// collection makes the exposure worth a finding.
var piiKeys = []string{"email", "first_name", "last_name", "full_name", "name", "phone", "student_no", "student_number", "share_token", "token"}

// dumpOne walks one entity collection with the grammar's native paging,
// storing rows as scrape items and returning the row count plus any PII
// fields seen. Idempotent storage and the row cap keep the walk bounded; an
// identical page ends it early. A mid-walk 401 on the authed walk means the
// session expired: reported, never silent.
func (r *Run) dumpOne(cl *httpclient.Client, g *Grammar, entitiesURL, entity string, cap int) (int64, []string, string) {
	stored := int64(0)
	pii := map[string]bool{}
	prevSHA := ""
	skip := 0
	stopped := ""
	for stored < int64(cap) && r.ctx.Err() == nil {
		walkURL := pageParams(g, entitiesURL, skip, dumpPageLimit)
		probe, err := cl.Get(r.ctx, walkURL, r.acceptJSON())
		if err != nil {
			break
		}
		if probe.Status == 401 && stored > 0 {
			stopped = fmt.Sprintf("session expired or gate re-engaged after %d rows", stored)
			break
		}
		if probe.Status != 200 {
			break
		}
		var rows []map[string]any
		if err := json.Unmarshal([]byte(probe.Body), &rows); err != nil || len(rows) == 0 {
			break
		}
		sha := sha256s([]byte(probe.Body))
		if sha == prevSHA {
			break // identical page: the listing is done
		}
		prevSHA = sha

		for _, row := range rows {
			for _, k := range piiKeys {
				if _, ok := row[k]; ok {
					pii[k] = true
				}
			}
		}
		chunk := map[string]any{"entity": entity, "skip": skip, "count": len(rows), "rows": rows}
		_ = r.store.SaveScrapeItem(r.id, "dump:"+entity, fmt.Sprint(skip), mustJSON(chunk))
		stored += int64(len(rows))
		if len(rows) < dumpPageLimit {
			break
		}
		skip += len(rows)
	}
	fields := make([]string, 0, len(pii))
	for k := range pii {
		fields = append(fields, k)
	}
	return stored, fields, stopped
}

// stageDump walks every readable entity collection the API walk proved,
// bounded by DumpCap: anonymously readable ones through the anon client
// (PII rows raise exposure records), and - when a session is configured -
// gated paths the permission map proved authed-readable, through the
// session client. The two passes are kept separate: anon exposure is the
// finding; authed dumps are the operator's own data.
func (r *Run) stageDump(apis []*APIPath, fingerprint string) {
	if !r.opts.dumpOn() || fingerprint == "" {
		return
	}
	r.setStage("dump")
	for _, ap := range apis {
		if r.ctx.Err() != nil {
			return
		}
		anonReadable := ap.Anon == stData && ap.Schema != nil
		authedReadable := r.hasAuth() && ap.Authed == stData && ap.Schema != nil &&
			(ap.Anon == "401" || ap.Anon == "403")
		if !anonReadable && !authedReadable {
			continue
		}
		entity := entityName(ap.Path)
		if entity == "" || strings.HasPrefix(entity, "{") {
			continue
		}
		entitiesURL := ap.Path
		if !strings.Contains(entitiesURL, "limit=") {
			entitiesURL += "?limit=1"
		}
		// count first (methodology: one call decides whether to pull) -
		// with the same client that will do the walk
		cl := r.anonClient
		if authedReadable && !anonReadable {
			cl = r.client
		}
		if n, ok := countFor(cl, grammarFor(fingerprint), entitiesURL); ok {
			ap.Count = &n
			if n > int64(r.opts.DumpCap) {
				_ = r.store.SaveScrapeItem(r.id, "dump:"+entity, "sizing", mustJSON(map[string]any{
					"entity": entity, "count": n, "dumped": false,
					"note": fmt.Sprintf("count %d above the dump cap %d - use the export cap to pull it", n, r.opts.DumpCap),
				}))
				continue
			}
		}
		u := sameHostURL(mustURL(r.target), entitiesURL)
		if u == nil {
			continue
		}
		stored, pii, stopped := r.dumpOne(cl, grammarFor(fingerprint), u.String(), entity, r.opts.DumpCap)
		if stored == 0 {
			continue
		}
		r.mu.Lock()
		r.stat.RowsDumped += stored
		r.mu.Unlock()
		if stopped != "" {
			_ = r.store.SaveScrapeItem(r.id, "dump:"+entity, "note", mustJSON(map[string]any{
				"entity": entity, "note": stopped,
			}))
		}
		if len(pii) > 0 && anonReadable {
			rec := map[string]any{
				"entity":     entity,
				"path":       ap.Path,
				"rows":       stored,
				"pii_fields": pii,
				"anon":       true,
				"note":       "an anonymous client (no session) read these records - the login wall is cosmetic for this endpoint",
			}
			_ = r.store.SaveScrapeItem(r.id, "exposure", ap.Path, mustJSON(rec))
		}
	}
}

// ---- exposure findings ----------------------------------------------------

// maxExposureFindings bounds the finding bridge: one finding per exposed
// entity, capped so a 30-entity dump does not flood the findings table.
const maxExposureFindings = 5

// raiseExposureFindings turns exposure records into quote-verified findings
// against the scrape's workspace (the evidence is the captured sample: the
// exact bytes an anonymous client received).
func (r *Run) raiseExposureFindings() {
	if !r.opts.dumpOn() {
		return
	}
	exposures, err := r.store.ListScrapeItems(r.id, "exposure")
	if err != nil {
		return
	}
	raised := 0
	for _, it := range exposures {
		if raised >= maxExposureFindings {
			break
		}
		var rec map[string]any
		if err := json.Unmarshal([]byte(it.Data), &rec); err != nil {
			continue
		}
		entity, _ := rec["entity"].(string)
		path, _ := rec["path"].(string)
		rows, _ := rec["rows"].(float64)
		fieldsRaw, _ := rec["pii_fields"].([]any)
		var fields []string
		for _, fv := range fieldsRaw {
			if s, ok := fv.(string); ok {
				fields = append(fields, s)
			}
		}
		title := fmt.Sprintf("Anonymous data exposure: %s (%d records) via %s", entity, int64(rows), path)
		f := &core.Finding{
			ID:          uuid.NewString(),
			ScanID:      r.id,
			Title:       truncate(title, 160),
			Severity:    core.SevHigh,
			Verdict:     core.VerdictVulnerable,
			Confidence:  0.9,
			Asset:       truncate(r.target+path, 200),
			Module:      "scraper_exposure",
			Description: fmt.Sprintf("The endpoint %s served %d %s records to an anonymous client (no session). Exposed fields include: %s. The login wall is UI-only for this API surface.", path, int64(rows), entity, strings.Join(fields, ", ")),
			Tags:        []string{"scraper", "exposure", "anon-access"},
			Evidence: []core.Evidence{
				{Kind: "request", Content: "GET " + r.target + path, Metadata: map[string]string{"format": "http"}},
				{Kind: "note", Content: "anonymous client (no cookie, no bearer) received record data; fields: " + strings.Join(fields, ", ")},
			},
		}
		if err := r.store.AddFinding(f); err == nil {
			raised++
		}
	}
}
