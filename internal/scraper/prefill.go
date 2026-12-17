package scraper

// The live-dump prefill (operator request): what a scrape discovered about
// the target's entity collections, resolved for the console's dump form so
// the operator edits facts instead of typing them from memory (the old form
// hardcoded one campaign's test target into the UI defaults). Everything
// here comes from STORED scrape items - no new requests, no assumptions.

import (
	"encoding/json"
	"strings"

	"github.com/IloveSinigang666/zerqon/internal/storage"
)

// DumpEntity is one entity collection the dump can pull.
type DumpEntity struct {
	Name string `json:"name"`
	// Path is the collection path the API walk PROVED readable (no paging
	// params). When set it wins over grammar derivation; empty = derive
	// from the platform grammar (base44 needs the app id).
	Path string `json:"path,omitempty"`
}

// DumpPrefill is the dump form's starting point.
type DumpPrefill struct {
	// Platform is the backend fingerprint (base44, supabase, wordpress,
	// ...). Empty = nothing harvested named a stack; the dump then pages
	// whatever paths were harvested with generic limit/skip paging.
	Platform string `json:"platform,omitempty"`
	// AppID is the resolved BaaS application id (config anchor > path-
	// embedded), the anchor base44-style grammars build routes around.
	AppID string `json:"app_id,omitempty"`
	// Origin is the target the scrape ran against.
	Origin string `json:"origin,omitempty"`
	// Entities are the readable collections: named by the grammar where it
	// can, carried as proven paths where it cannot.
	Entities []DumpEntity `json:"entities"`
}

// BuildDumpPrefill summarizes stored scrape items: the platform fingerprint
// (detected from the harvested origins and paths - pure string matching,
// zero requests), the app id (config anchor beats a path-embedded id), and
// the entity collections the API walk proved readable. A scrape with no
// API intelligence returns an honest near-empty prefill.
func BuildDumpPrefill(items []storage.ScrapeItem, target string) DumpPrefill {
	p := DumpPrefill{Origin: target}

	var paths []string      // every harvested API path (fingerprint feed)
	ids := map[string]int{} // app ids seen in paths -> occurrences
	readable := map[string]DumpEntity{}
	configID := ""
	seenConfig := map[string]bool{}

	for _, it := range items {
		switch {
		case it.Type == "apipath":
			var ap APIPath
			if err := json.Unmarshal([]byte(it.Data), &ap); err != nil {
				continue
			}
			clean := strings.SplitN(ap.Path, "?", 2)[0]
			if clean == "" {
				continue
			}
			paths = append(paths, ap.Path)
			if m := appIDRe.FindStringSubmatch(clean); m != nil {
				ids[m[1]]++
			}
			// readable = anonymously or (with a session) authed data; the
			// dump needs at least one of the two to have been proven.
			if ap.Anon != stData && ap.Authed != stData {
				continue
			}
			name := entityName(clean)
			if name == "" || strings.HasPrefix(name, "{") {
				continue
			}
			// prefer the shallowest proven path per entity: /api/apps/<id>/
			// entities/E over a deeper variant the walk also saw
			if cur, ok := readable[name]; !ok || len(clean) < len(cur.Path) || cur.Path == "" {
				readable[name] = DumpEntity{Name: name, Path: clean}
			}
		case it.Type == "configleak":
			var cl ConfigLeak
			if err := json.Unmarshal([]byte(it.Data), &cl); err != nil {
				continue
			}
			if cl.Kind != "appid" || cl.Value == "" || seenConfig[cl.Value] {
				continue
			}
			seenConfig[cl.Value] = true
			// the same hex shape the app-id harvest accepts (20-32 hex)
			if len(cl.Value) >= 20 && len(cl.Value) <= 32 && isHex(cl.Value) {
				configID = cl.Value
			}
		}
	}

	p.Platform = detectFingerprint([]string{target}, paths)
	// id priority mirrors the bundle harvest: config anchor > path-embedded
	if configID != "" {
		p.AppID = configID
	} else {
		best, bestN := "", 0
		for id, n := range ids {
			if n > bestN {
				best, bestN = id, n
			}
		}
		p.AppID = best
	}
	for _, e := range orderedEntities(readable) {
		p.Entities = append(p.Entities, e)
	}
	return p
}

// orderedEntities renders the readable collections in a stable order:
// entities with a proven path first (alphabetical), so the dialog's list
// does not reshuffle between loads.
func orderedEntities(readable map[string]DumpEntity) []DumpEntity {
	names := make([]string, 0, len(readable))
	for n := range readable {
		names = append(names, n)
	}
	// simple insertion sort keeps this dependency-free and stable enough
	for i := 1; i < len(names); i++ {
		for j := i; j > 0 && names[j] < names[j-1]; j-- {
			names[j], names[j-1] = names[j-1], names[j]
		}
	}
	out := make([]DumpEntity, 0, len(names))
	for _, n := range names {
		out = append(out, readable[n])
	}
	return out
}

// isHex reports whether s is lowercase/uppercase hex.
func isHex(s string) bool {
	for _, r := range s {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F')) {
			return false
		}
	}
	return len(s) > 0
}
