package scraper

// The collection stage: enumerate a <select>'s items from the crawl's
// stored digests and fetch each per-item view - the engine behind list
// pages like an exam databank (printexam.php's examid dropdown →
// testview.php?examid={id}). Every fetched view is a real page (digest +
// raw HTML, drawer/export/ZIP all carry it) that also runs through the
// harvester, so tables, contacts and leaks inside item views are
// collected too. GET-only, rate-limited, cancellation-checked per item;
// caps: maxCollectionHits views per run.

import (
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

// placeholderID matches punctuation-only option values ("#", "-", "-"):
// dropdown placeholders that would waste view fetches.
var placeholderID = regexp.MustCompile(`^[^\w]+$`)

// findSelectItems loads the run's stored digests and returns the deduped
// items of every select matching name - the list may appear on several
// pages; items merge by value.
func (r *Run) findSelectItems(name string) []SelectOption {
	pages, err := r.store.ListScrapePages(r.id)
	if err != nil {
		return nil
	}
	seen := map[string]bool{}
	var out []SelectOption
	for _, pm := range pages {
		var p Page
		if json.Unmarshal([]byte(pm.Digest), &p) != nil {
			continue
		}
		for _, s := range p.Selects {
			if s.Name != name {
				continue
			}
			for _, o := range s.Options {
				if o.Value == "" || placeholderID.MatchString(o.Value) {
					continue
				}
				if seen[o.Value] {
					continue
				}
				seen[o.Value] = true
				out = append(out, o)
			}
		}
	}
	return out
}

// resolveCollectionURL substitutes {id}/{label} and resolves the template
// against the scrape's base under the same scope policy as every other
// fetch (same host, target's scheme, fragment stripped).
func resolveCollectionURL(base *url.URL, tmpl, id, label string) *url.URL {
	s := strings.ReplaceAll(tmpl, "{id}", url.QueryEscape(id))
	s = strings.ReplaceAll(s, "{label}", url.QueryEscape(label))
	return sameHostURL(base, s)
}

// stageCollections runs every configured collection spec.
func (r *Run) stageCollections() {
	r.setStage("collections")
	base := mustURL(r.target)
	hc := &harvestCounters{}
	for _, spec := range r.opts.Collections {
		if r.ctx.Err() != nil || hc.views >= maxCollectionHits {
			return
		}
		if strings.TrimSpace(spec.Select) == "" || len(spec.Views) == 0 {
			continue
		}
		items := r.findSelectItems(spec.Select)
		if len(items) == 0 {
			continue
		}
		seenURL := map[string]bool{}
		for _, item := range items {
			if r.ctx.Err() != nil || hc.views >= maxCollectionHits {
				return
			}
			for kind, tmpl := range spec.Views {
				if r.ctx.Err() != nil || hc.views >= maxCollectionHits {
					return
				}
				u := resolveCollectionURL(base, tmpl, item.Value, item.Label)
				if u == nil || seenURL[u.String()] {
					continue
				}
				seenURL[u.String()] = true
				r.setCurrent(u.String())

				rec := HarvestRecord{
					Kind: hItem, List: spec.Select, ID: item.Value,
					Label: item.Label, URL: u.String(),
				}
				if probe, err := r.fetchPage(u.String()); err != nil {
					rec.Code = 0 // honest: transport failure
				} else {
					rec.Code = probe.Status
					b := []byte(probe.Body)
					page := extractPage(b, u)
					page.Code = probe.Status
					page.Kind = classifyPage(probe.Status, probe.Headers.Get("Content-Type"), b, page)
					if v := detectChallenge(probe.Status, probe.Headers, b); v != "" {
						page.Kind = kindChallenge
					}
					r.addBytes(int64(len(b)))

					htmlGz := []byte(nil)
					if r.opts.RawHTML && page.Kind != kindAsset {
						htmlGz = gzBytes(b)
					}
					r.savePage(page, htmlGz)
					r.mu.Lock()
					r.stat.PagesDone++
					r.stat.PagesFound = r.stat.PagesDone
					r.mu.Unlock()

					if r.opts.harvestOn() && (page.Kind == kindContent || page.Kind == kindShell || page.Kind == kindLogin || page.Kind == kindWAFEmpty) {
						r.harvestPage(u.String(), page, b, hc)
					}
				}
				key := fmt.Sprintf("view|%s|%s|%s", spec.Select, kind, item.Value)
				if r.saveHarvest(key, rec, hc) {
					b2, _ := json.Marshal(rec)
					_ = r.store.SaveScrapeItem(r.id, "harvest", key, b2)
				}
			}
		}
	}
}
