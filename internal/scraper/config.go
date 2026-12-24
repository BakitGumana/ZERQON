package scraper

// Platform-agnostic client-config harvest (reconn A). The first manual step
// on any stack - hosted SPA or custom - is "find the id/config in the page,
// then use it". This mines config-shaped key/value pairs from every crawled
// page and every bundle, stores them as scrape items (type "configleak"),
// feeds discovered origins into the fingerprint detector, and gives the UI
// a "Client config / secrets" table.
//
// Ceiling unchanged: GET-only. Vendor origins are recorded, never contacted.

import (
	"regexp"
	"strings"
)

// ConfigLeak is one config/secret-shaped value found in a page or bundle.
type ConfigLeak struct {
	Source  string `json:"source"`            // page/bundle URL it came from
	Key     string `json:"key"`               // appId, anonKey, supabaseUrl, ...
	Value   string `json:"value"`             // full value (UI only; exports redact)
	Kind    string `json:"kind"`              // appid | apikey | id | url | origin | jwt | config
	Context string `json:"context,omitempty"` // provenance window
	From    string `json:"from"`              // page | bundle
}

var (
	// configKVRe matches config-shaped assignments in HTML/JS:
	// appId:"6a62…", VITE_SUPABASE_URL:"https://…", anonKey:`eyJ…`.
	// Key is case-insensitive; value is a quoted string.
	configKVRe = regexp.MustCompile(`(?i)\b([a-z0-9_]*?(?:app_?id|api_?key|anon_?key|public_?key|secret_?key|project_?id|client_?id|tenant_?id|auth_?domain|database_?url|storage_?bucket|supabase_?url|supabase_?anon_?key|base_?url|api_?base|ws_?url|firebase_?api_?key|measurement_?id))\b\s*[:=]\s*[\x60"']([^\x60"']{3,400})[\x60"']`)

	// metaTagRe / metaAttrRe parse <meta name=… content=…> config tags in
	// either attribute order.
	metaTagRe  = regexp.MustCompile(`(?is)<meta\s+([^>]{3,400})>`)
	metaAttrRe = regexp.MustCompile(`(?is)([a-z0-9_:-]+)\s*=\s*["']([^"']*)["']`)

	// configOriginRe finds known BaaS/vendor origins anywhere in a page or
	// bundle: the origin alone names the stack even without a key.
	configOriginRe = regexp.MustCompile(`https?://[A-Za-z0-9._\-]+\.(?:supabase\.co|supabase\.in|firebaseio\.com|firebasedatabase\.app|appwrite\.io|sanity\.io|base44\.app|hasura\.app)(?::[0-9]+)?`)

	// jwtRe records bearer-shaped client tokens (supabase anon keys are JWTs).
	jwtRe = regexp.MustCompile(`eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}`)

	// configMetaTokens: a <meta> name/property counts as config when it
	// carries one of these fragments.
	configMetaTokens = []string{
		"app-id", "app_id", "appid", "api-key", "api_key", "apikey",
		"client-id", "client_id", "supabase", "firebase",
		"auth-domain", "project-id", "project_id", "tenant",
	}
)

// isHTMLKind reports whether a page kind can carry mineable markup/config.
func isHTMLKind(kind string) bool {
	switch kind {
	case kindContent, kindShell, kindLogin, kindWAFEmpty:
		return true
	}
	return false
}

// mineConfig records config-shaped values from one page or bundle. Deduped
// by key+value across the run and capped by maxConfigLeaks.
func (r *Run) mineConfig(body, source, from string) {
	if len(body) < 8 {
		return
	}
	var found []ConfigLeak
	add := func(key, val, kind string) {
		key = strings.TrimSpace(key)
		val = strings.TrimSpace(val)
		if key == "" || val == "" || len(val) > 400 {
			return
		}
		// skip obvious placeholders/templates: not evidence
		if strings.Contains(val, "${") || strings.Contains(val, "{{") ||
			strings.Contains(val, "your-") || strings.Contains(val, "<") {
			return
		}
		found = append(found, ConfigLeak{
			Source:  source,
			Key:     key,
			Value:   val,
			Kind:    kind,
			Context: around(body, val, 160),
			From:    from,
		})
	}

	for _, m := range configKVRe.FindAllStringSubmatch(body, 40) {
		add(m[1], m[2], configKind(m[1], m[2]))
	}

	// <meta name="…" content="…"> config (either order)
	for _, tag := range metaTagRe.FindAllStringSubmatch(body, 30) {
		attrs := map[string]string{}
		for _, kv := range metaAttrRe.FindAllStringSubmatch(tag[1], 8) {
			attrs[strings.ToLower(kv[1])] = kv[2]
		}
		name := strings.ToLower(attrs["name"] + " " + attrs["property"] + " " + attrs["http-equiv"])
		if name == "" || attrs["content"] == "" || !metaConfigName(name) {
			continue
		}
		add(strings.TrimSpace(attrs["name"]+attrs["property"]), attrs["content"], configKind(name, attrs["content"]))
	}

	// known BaaS origins anywhere: the stack tell and the API base
	for _, o := range configOriginRe.FindAllString(body, 10) {
		add("origin", o, "origin")
	}

	// JWT-shaped client tokens
	for _, t := range jwtRe.FindAllString(body, 5) {
		add("token", t, "jwt")
	}

	r.recordConfigLeaks(found)
}

func metaConfigName(name string) bool {
	for _, t := range configMetaTokens {
		if strings.Contains(name, t) {
			return true
		}
	}
	return false
}

// configKind labels a leak for the UI/filtering.
func configKind(key, val string) string {
	k := strings.ToLower(key)
	switch {
	case strings.Contains(k, "app"):
		if isHexID(val) {
			return "appid"
		}
		return "id"
	case strings.Contains(k, "anon"), strings.Contains(k, "api"), strings.Contains(k, "secret"):
		if strings.HasPrefix(val, "eyJ") {
			return "jwt"
		}
		return "apikey"
	case strings.Contains(k, "project"), strings.Contains(k, "client"), strings.Contains(k, "tenant"):
		return "id"
	case strings.Contains(k, "url"), strings.Contains(k, "domain"),
		strings.Contains(k, "bucket"), strings.Contains(k, "base"), strings.Contains(k, "ws"):
		return "url"
	}
	return "config"
}

// isHexID reports whether v looks like a BaaS id (16-40 hex chars).
func isHexID(v string) bool {
	if len(v) < 16 || len(v) > 40 {
		return false
	}
	for _, c := range v {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
			return false
		}
	}
	return true
}

// recordConfigLeaks persists new leaks (deduped by key+value) and folds
// origins into the fingerprint feed.
func (r *Run) recordConfigLeaks(found []ConfigLeak) {
	r.mu.Lock()
	if r.seenConfig == nil {
		r.seenConfig = map[string]bool{}
	}
	var toSave []ConfigLeak
	for _, l := range found {
		if len(r.configLeaks) >= maxConfigLeaks {
			break
		}
		dedupe := l.Key + "\x00" + l.Value
		if r.seenConfig[dedupe] {
			continue
		}
		r.seenConfig[dedupe] = true
		r.configLeaks = append(r.configLeaks, l)
		toSave = append(toSave, l)
		if l.Kind == "origin" {
			r.configOrigins = append(r.configOrigins, l.Value)
		}
	}
	r.mu.Unlock()
	for _, l := range toSave {
		// scrape_items is unique on (scrape_id, type, url): suffix the key
		// so two leaks from the same page/bundle do not overwrite each
		// other. The real source URL rides the record itself.
		_ = r.store.SaveScrapeItem(r.id, "configleak", l.Source+"|"+l.Key, mustJSON(l))
	}
}

// configOriginsSnapshot copies the vendor origins mined from configs (the
// fingerprint feed).
func (r *Run) configOriginsSnapshot() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.configOrigins...)
}

// guessFingerprint names the stack from the target host, the mined config
// origins and the head prefixes - the safety net when the bundle walk came
// up empty. A hosted platform's own domain is the strongest tell.
func (r *Run) guessFingerprint() string {
	if u := mustURL(r.target); u != nil {
		h := strings.ToLower(u.Hostname())
		if strings.HasSuffix(h, ".base44.app") || h == "base44.app" {
			return "base44"
		}
	}
	for _, o := range r.configOriginsSnapshot() {
		lo := strings.ToLower(o)
		switch {
		case strings.Contains(lo, "supabase."):
			return "supabase"
		case strings.Contains(lo, "firebaseio.com"), strings.Contains(lo, "firebasedatabase.app"):
			return "firebase"
		case strings.Contains(lo, "appwrite.io"):
			return "appwrite"
		case strings.Contains(lo, "sanity.io"):
			return "sanity"
		case strings.Contains(lo, "base44.app"):
			return "base44"
		}
	}
	for _, p := range r.headPrefixesSnapshot() {
		if strings.Contains(p, "app-logs") {
			return "base44"
		}
	}
	return ""
}
