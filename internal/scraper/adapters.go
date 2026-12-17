package scraper

// Stack adapters (reconn methodology phase 2): per-platform grammar as
// data. Each adapter declares its fingerprint tells, how to derive entity
// collection paths, its count oracle, its native paging scheme, and its
// config/auth probe. Adding a platform = adding a row here + its test,
// never an edit to the runner.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	"github.com/IloveSinigang666/zerqon/internal/core"
)

// Grammar is one platform's API shape.
type Grammar struct {
	// name is assigned at registration (the fingerprint key).
	name string
	// Tells: any hit in the harvested origins/paths/head prefixes scores
	// the stack (min two independent signals before selection).
	tells []string
	// derive builds the entity collection candidates. bundlePaths are the
	// raw harvested literals (the base44 mount decision needs them);
	// headPrefixes are the page-head API prefixes (the beacon pivot).
	derive func(appID string, entities, bundlePaths, headPrefixes []string) []string
	// countSuffix, when set, is appended to the collection URL for the
	// dedicated count oracle (base44: /count).
	countSuffix string
	// countBody parses a count from a response body (the /count oracle's
	// bare number, or the platform's meta envelope).
	countBody func(body string) (int64, bool)
	// countHead names a response header carrying the count (WP).
	countHead string
	// pageQuery is the native paging scheme: query params for skip/limit.
	pageQuery func(skip, limit int) url.Values
	// configPath builds the stack's config/auth probe path ("" = none);
	// the probe's verdict rides the response body/name.
	configPath  func(appID string) string
	configField string
	configOpenV string
	// pathShape: the mount the grammar's derived paths speak, for the
	// router-fallback drop ("", = no drop).
	pathShape string
	// collection resolves one entity's CLEAN collection path (no paging
	// params) for a live re-dump: the same route shape derive probes,
	// minus the probe query. Nil = the grammar derives nothing (stub
	// grammars whose collections are whole harvested paths) or needs
	// harvested routes.
	collection func(appID, entity string) string
}

// grammars is the adapter registry, keyed by fingerprint name.
var grammars = map[string]*Grammar{}

func registerGrammar(name string, g *Grammar) {
	g.name = name
	grammars[name] = g
}

// grammarFor returns the adapter for a fingerprint name, or nil (generic:
// harvested path-shaped literals are the only candidates).
func grammarFor(fingerprint string) *Grammar { return grammars[fingerprint] }

// KnownGrammar reports whether the fingerprint has a registered adapter.
func KnownGrammar(fingerprint string) bool { return grammarFor(fingerprint) != nil }

// CollectionPath resolves one entity's clean collection path under the
// named platform grammar (no paging params; the dump pages it with
// DumpPageURL). Harvested paths - routes the API walk already PROVED -
// override this derivation at the caller. "" when the grammar derives
// nothing (the stub grammars), needs an app id and got none, or the
// fingerprint is unknown.
func CollectionPath(fingerprint, appID, entity string) string {
	g := grammarFor(fingerprint)
	if g == nil || g.collection == nil {
		return ""
	}
	return g.collection(appID, entity)
}

// DumpPageURL addresses one page of a collection with the platform's
// NATIVE paging scheme (base44 limit/skip, pocketbase perPage/page, the
// number-based schemes, ...). An unknown or empty fingerprint falls back
// to the generic limit/skip paging - the shape the dump defaults to.
func DumpPageURL(fingerprint, collectionURL string, skip, limit int) string {
	return pageParams(grammarFor(fingerprint), collectionURL, skip, limit)
}

// headPrefixMountAPI reports whether a head prefix proves the stack's API
// mount (used by grammars whose derive needs the /api/ decision).
func headPrefixMountAPI(prefixes []string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(p, "/api/") {
			return true
		}
	}
	return false
}

// deriveEntities is the shared entity-list derivation for grammars whose
// collections are one path pattern + entity name.
func deriveEntities(pattern func(entity string) string, entities []string) []string {
	out := make([]string, 0, len(entities))
	for _, e := range entities {
		out = append(out, pattern(e))
	}
	return out
}

func init() {
	// base44: /api/apps/{id}/entities/{E} — the reference adapter. Mount
	// decision: an /api/apps/ literal in the bundle OR a head prefix
	// starting /api/ proves the API mount; /apps/{id}/... without it is
	// the SPA router's HTML fallback (200 + index.html).
	registerGrammar("base44", &Grammar{
		tells:       []string{"/apps/", "/entities/"},
		countSuffix: "/count",
		countBody: func(body string) (int64, bool) {
			if m := countRe.FindStringSubmatch(body); m != nil {
				return parseCount(m[1]), true
			}
			// live base44 returns the envelope {"count":N}, not a bare
			// number; accepting both keeps sizing (and the cap decision)
			// working against the real API.
			var r struct {
				Count int64 `json:"count"`
			}
			if json.Unmarshal([]byte(body), &r) == nil && r.Count > 0 {
				return r.Count, true
			}
			return 0, false
		},
		pageQuery: func(skip, limit int) url.Values {
			v := url.Values{}
			v.Set("limit", fmt.Sprint(limit))
			v.Set("skip", fmt.Sprint(skip))
			return v
		},
		configPath:  func(appID string) string { return "/api/apps/public/prod/public-settings/by-id/" + appID },
		configField: "public_settings",
		configOpenV: "public_without_login",
		pathShape:   "/apps/",
		// the API mount the methodology curls; a harvested path (the API
		// walk proved /apps/ mounts there) overrides at the caller.
		collection: func(appID, entity string) string {
			if appID == "" {
				return ""
			}
			return "/api/apps/" + appID + "/entities/" + entity
		},
		derive: func(appID string, entities, bundlePaths, headPrefixes []string) []string {
			if appID == "" {
				return nil
			}
			prefix := "/api/apps/"
			if !containsAPIShape(bundlePaths) && !headPrefixMountAPI(headPrefixes) {
				prefix = "/apps/"
			}
			var out []string
			for _, e := range entities {
				out = append(out, prefix+appID+"/entities/"+e+"?limit=1")
			}
			return out
		},
	})
	// supabase
	registerGrammar("supabase", &Grammar{
		tells: []string{"/rest/v1/", "supabase.co"},
		derive: func(appID string, entities, bundlePaths, headPrefixes []string) []string {
			return deriveEntities(func(e string) string { return "/rest/v1/" + e + "?select=*" }, entities)
		},
		collection: func(appID, entity string) string { return "/rest/v1/" + entity },
		countBody: func(body string) (int64, bool) {
			// PostgREST: Content-Range carries the count; a cheap body
			// probe with limit=1 has no count without the header - sizing
			// falls back to the count suffix probe when wired per-platform
			return 0, false
		},
		pageQuery: func(skip, limit int) url.Values {
			v := url.Values{}
			v.Set("select", "*")
			v.Set("limit", fmt.Sprint(limit))
			v.Set("offset", fmt.Sprint(skip))
			return v
		},
	})
	// pocketbase
	registerGrammar("pocketbase", &Grammar{
		tells: []string{"/api/collections", "pb_"},
		derive: func(appID string, entities, bundlePaths, headPrefixes []string) []string {
			return deriveEntities(func(e string) string { return "/api/collections/" + e + "/records" }, entities)
		},
		collection: func(appID, entity string) string { return "/api/collections/" + entity + "/records" },
		countBody: func(body string) (int64, bool) {
			var r struct {
				TotalItems int64 `json:"totalItems"`
			}
			if err := json.Unmarshal([]byte(body), &r); err == nil && r.TotalItems > 0 {
				return r.TotalItems, true
			}
			return 0, false
		},
		pageQuery: func(skip, limit int) url.Values {
			v := url.Values{}
			v.Set("perPage", fmt.Sprint(limit))
			v.Set("page", fmt.Sprint(skip/limit+1))
			return v
		},
	})
	// directus
	registerGrammar("directus", &Grammar{
		tells: []string{"/items/", "directus"},
		derive: func(appID string, entities, bundlePaths, headPrefixes []string) []string {
			return deriveEntities(func(e string) string { return "/items/" + e + "?limit=1" }, entities)
		},
		collection: func(appID, entity string) string { return "/items/" + entity },
		countBody: func(body string) (int64, bool) {
			var r struct {
				Meta struct {
					FilterCount int64 `json:"filter_count"`
				} `json:"meta"`
			}
			if err := json.Unmarshal([]byte(body), &r); err == nil && r.Meta.FilterCount > 0 {
				return r.Meta.FilterCount, true
			}
			return 0, false
		},
		pageQuery: func(skip, limit int) url.Values {
			v := url.Values{}
			v.Set("limit", fmt.Sprint(limit))
			v.Set("page", fmt.Sprint(skip/limit+1))
			return v
		},
	})
	// wordpress
	registerGrammar("wordpress", &Grammar{
		tells:     []string{"/wp-json/", "wp-content"},
		countHead: "X-WP-Total",
		derive: func(appID string, entities, bundlePaths, headPrefixes []string) []string {
			return deriveEntities(func(e string) string { return "/wp-json/wp/v2/" + e + "?per_page=1" }, entities)
		},
		collection: func(appID, entity string) string { return "/wp-json/wp/v2/" + entity },
		pageQuery: func(skip, limit int) url.Values {
			v := url.Values{}
			v.Set("per_page", fmt.Sprint(limit))
			v.Set("page", fmt.Sprint(skip/limit+1))
			return v
		},
	})
	// appwrite
	registerGrammar("appwrite", &Grammar{
		tells: []string{"appwrite.io"},
		derive: func(appID string, entities, bundlePaths, headPrefixes []string) []string {
			return deriveEntities(func(e string) string { return "/v1/" + e + "?limit=1" }, entities)
		},
		collection: func(appID, entity string) string { return "/v1/" + entity },
		countBody: func(body string) (int64, bool) {
			var r struct {
				Total int64 `json:"total"`
			}
			if err := json.Unmarshal([]byte(body), &r); err == nil && r.Total > 0 {
				return r.Total, true
			}
			return 0, false
		},
		pageQuery: func(skip, limit int) url.Values {
			v := url.Values{}
			v.Set("limit", fmt.Sprint(limit))
			return v
		},
	})
	// firebase: whole-path pulls from harvested literals, nothing to derive
	registerGrammar("firebase", &Grammar{
		tells:      []string{"firebaseio.com", "firebasedatabase.app"},
		derive:     func(appID string, entities, bundlePaths, headPrefixes []string) []string { return nil },
		pageQuery:  func(skip, limit int) url.Values { return url.Values{} },
		countBody:  func(body string) (int64, bool) { return 0, false },
		collection: nil, // collections are whole harvested paths, never derived
	})
	// hasura: GET-only ceiling - GraphQL needs POST, so this stays a stub
	registerGrammar("hasura", &Grammar{
		tells:      []string{"/v1/graphql"},
		derive:     func(appID string, entities, bundlePaths, headPrefixes []string) []string { return nil },
		pageQuery:  func(skip, limit int) url.Values { return url.Values{} },
		countBody:  func(body string) (int64, bool) { return 0, false },
		collection: nil,
	})
	// sanity: query-based; the GROQ stub derives nothing yet
	registerGrammar("sanity", &Grammar{
		tells:      []string{"api.sanity.io"},
		derive:     func(appID string, entities, bundlePaths, headPrefixes []string) []string { return nil },
		pageQuery:  func(skip, limit int) url.Values { return url.Values{} },
		countBody:  func(body string) (int64, bool) { return 0, false },
		collection: nil,
	})
}

// deriveFor dispatches to the grammar's derive (or nil for generic).
func deriveFor(fingerprint, appID string, entities, bundlePaths, headPrefixes []string) []string {
	if g := grammarFor(fingerprint); g != nil && g.derive != nil {
		return g.derive(appID, entities, bundlePaths, headPrefixes)
	}
	return nil
}

// countClient is the minimal client seam for the count/page helpers
// (*httpclient.Client in production, fakes in tests).
type countClient interface {
	Get(ctx context.Context, url string, headers map[string]string) (*core.Probe, error)
}

// countFor sizes one collection through the grammar: the dedicated count
// suffix when present, then the body parser, then the count header.
// Returns the count and whether it was found. The grammar may be nil
// (generic: no sizing oracle).
func countFor(cl countClient, g *Grammar, entitiesURL string) (int64, bool) {
	if g == nil || cl == nil {
		return 0, false
	}
	ctx := context.Background()
	if g.countSuffix != "" {
		cu := strings.TrimSuffix(entitiesURL, "/") + g.countSuffix
		cu = strings.Replace(cu, "?limit=1"+g.countSuffix, g.countSuffix+"?limit=1", 1)
		if probe, err := cl.Get(ctx, cu, map[string]string{"Accept": "application/json"}); err == nil && probe.Status == 200 {
			if n, ok := g.countBody(probe.Body); ok {
				return n, true
			}
		}
	}
	if probe, err := cl.Get(ctx, entitiesURL, map[string]string{"Accept": "application/json"}); err == nil && probe.Status == 200 {
		if g.countBody != nil {
			if n, ok := g.countBody(probe.Body); ok {
				return n, true
			}
		}
		if g.countHead != "" {
			if v := probe.Headers.Get(g.countHead); v != "" {
				if m := countRe.FindStringSubmatch(v); m != nil {
					return parseCount(m[1]), true
				}
			}
		}
	}
	return 0, false
}

// pageParams builds the native paging query for one walk step.
func pageParams(g *Grammar, entitiesURL string, skip, limit int) string {
	u := mustURL(entitiesURL)
	q := u.Query()
	var params url.Values
	if g != nil && g.pageQuery != nil {
		params = g.pageQuery(skip, limit)
	}
	if params == nil {
		params = url.Values{}
		params.Set("limit", fmt.Sprint(limit))
		params.Set("skip", fmt.Sprint(skip))
	}
	for k, vs := range q {
		for _, v := range vs {
			if params.Get(k) == "" {
				params.Add(k, v)
			}
		}
	}
	u.RawQuery = params.Encode()
	return u.String()
}
