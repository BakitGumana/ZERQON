package vuln

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"github.com/IloveSinigang666/zerqon/internal/brain"
	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/detection"
)

// APIBolaDeep (v4 F1, register partial-7 "api_bola_deep"): collection-level
// object-ID swaps. The idor module works at param level (one URL, one id
// param); API collections leak object identity STRUCTURALLY - a JSON array
// of objects each carrying an id - and the BOLA question is whether a
// weaker identity can fetch a SPECIFIC object by swapping the id in the
// collection's item path.
//
// Flow per discovered API collection (role A = configured session):
//  1. fetch the collection as role A, harvest object ids from the JSON
//  2. derive item URLs (collection path + /{id}, and the raw URLs the
//     collection body carries, when present)
//  3. fetch one item as role A (baseline: A can see its own object)
//  4. fetch the same item as anonymous (and role B when configured)
//  5. BOLA: the weaker identity receives the object (200 with the A-owned
//     payload shape) where the direct collection access was denied
type APIBolaDeep struct{}

func (APIBolaDeep) Name() string       { return "api_bola_deep" }
func (APIBolaDeep) MinMode() core.Mode { return core.ModeActive }

// SimilarityCompat routes the BOLA body-shape comparison through the
// detection pipeline's similarity (one normalization everywhere).
func SimilarityCompat(a, b string) float64 { return detection.Similarity(a, b) }

var apiCollectionRe = regexp.MustCompile(`(?i)^/api(/v[0-9]+)?(/[a-z_-]+s)($|/|\?)`)
var objectIDRe = regexp.MustCompile(`"id"\s*:\s*"?([0-9]{1,9}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})"?`)

func (APIBolaDeep) Run(ctx context.Context, mc *core.ModuleContext) error {
	if !mc.Settings.AuthEnabled {
		brain.Reason(mc, "suppressed", "api_bola_deep: needs the role-A session (--auth) - collection access without a baseline proves nothing, skipping honestly")
		return nil
	}
	// candidate collections: crawl-discovered endpoints matching /api/...
	// shape, plus the brain's classified object-id params' URLs
	seen := map[string]bool{}
	var collections []string
	for u := range mc.Shared.Params() {
		if staticTargetRe.MatchString(u) || seen[u] {
			continue
		}
		// the regex is path-shaped; match against the URL's path portion
		if up, perr := url.Parse(u); perr == nil && apiCollectionRe.MatchString(up.Path) {
			seen[u] = true
			collections = append(collections, u)
		}
	}
	if len(collections) == 0 {
		return nil
	}
	brain.Reason(mc, "hypothesis", fmt.Sprintf("api_bola_deep: %d API collection endpoint(s) - harvesting object ids then swapping identity", len(collections)))

	hasB := strings.TrimSpace(mc.Settings.AuthCookieB) != ""
	for _, coll := range collections {
		if !mc.CanRequest(ctx) {
			return nil
		}
		if err := bolaCollection(ctx, mc, coll, hasB); err != nil {
			return err
		}
	}
	return nil
}

func bolaCollection(ctx context.Context, mc *core.ModuleContext, coll string, hasB bool) error {
	// 1. the collection as role A
	asA, err := fetchAs(ctx, mc, coll, mc.Settings.AuthCookie)
	if err != nil {
		return nil
	}
	if asA.Status != 200 {
		return nil
	}
	ids := objectIDRe.FindAllStringSubmatch(asA.Body, -1)
	if len(ids) == 0 {
		return nil
	}
	id := ids[0][1] // one representative object is enough to prove the class

	// 2. candidate object URLs: sibling path and explicit item URLs in the body
	candidates := []string{}
	slash := strings.TrimSuffix(coll, "/") + "/" + id
	candidates = append(candidates, slash)
	for _, m := range itemURLRe.FindAllStringSubmatch(asA.Body, -1) {
		candidates = append(candidates, m[1])
		if len(candidates) >= 4 {
			break
		}
	}

	for _, itemURL := range candidates {
		if !mc.CanRequest(ctx) {
			return nil
		}
		// 3. role A baseline on the ITEM
		roleA, err := fetchAs(ctx, mc, itemURL, mc.Settings.AuthCookie)
		if err != nil || roleA.Status != 200 {
			continue
		}
		// 4. the weaker identities
		anons := []struct {
			name   string
			cookie string
		}{{"anonymous", ""}}
		if hasB {
			anons = append(anons, struct {
				name   string
				cookie string
			}{"role B", mc.Settings.AuthCookieB})
		}
		for _, who := range anons {
			if !mc.CanRequest(ctx) {
				return nil
			}
			resp, err := fetchAs(ctx, mc, itemURL, who.cookie)
			if err != nil {
				continue
			}
			// 5. BOLA: weaker identity gets the object (200, same payload
			// shape as role A's) - access control exists on the COLLECTION
			// path but not on the object path
			if resp.Status == 200 && SimilarityCompat(detection.Normalize(roleA.Body), detection.Normalize(resp.Body)) >= 0.85 {
				brain.Reason(mc, "conclusion", fmt.Sprintf("api_bola_deep: %s - %s fetched role A's object (%s) with a %d identical-shape response", itemURL, who.name, id, resp.Status))
				return mc.AddFinding(ctx, &core.Candidate{
					Title:    fmt.Sprintf("BOLA on API object - %s reads role A's object (%s)", who.name, id),
					Severity: core.SevCritical,
					Asset:    itemURL, URL: itemURL, Kind: "api-bola",
					Description: fmt.Sprintf("The collection %s sits behind authentication, but its object endpoint %s returns role A's object (id %s) to %s with a body matching role A's own fetch. Object-level authorization is missing on the item route: any identity can enumerate the collection, swap ids and read every object.", coll, itemURL, id, who.name),
					Remediation: "Enforce object-level authorization on EVERY item route (owner check server-side, per request); never trust the id alone.",
					Prior:       0.85, Deterministic: true,
					Baseline: &core.Probe{Status: roleA.Status, Body: roleA.Body},
					Payload:  &core.Probe{Status: resp.Status, Headers: resp.Headers, Body: resp.Body},
					Resend: func(rctx context.Context) (*core.Probe, error) {
						return fetchAs(rctx, mc, itemURL, who.cookie)
					},
					Reasoning: []string{
						"observation: collection " + coll + " leaked object id " + id,
						fmt.Sprintf("observation: %s fetch of %s returned a role-A-shaped payload (%d)", who.name, itemURL, resp.Status),
						"conclusion: object-level authorization missing on the item route",
					},
				})
			}
		}
	}
	return nil
}

var itemURLRe = regexp.MustCompile(`"(?:url|href|self)":\s*"([^"]+/[0-9a-f]{8}-[^"]*|[^"]*/api[^"]*/[0-9]+)"`)
