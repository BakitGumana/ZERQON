package scraper

// The harvest pass: turn what Stage A captures into DATA. Per page,
// right where the raw HTML and digest are already in hand:
//
//   - table-row  every HTML table row as a structured record (a databank
//                is mostly tables; the digest used to skip them)
//   - contact    the digest's emails/phones/socials, aggregated site-wide
//   - file       documents the site exposes — directory-listing entries
//                with size/date, plus doc-extension links — cataloged,
//                not downloaded (downloads are a separate opt-in stage)
//   - kv         label:value leakage in text and comments (internal
//                hosts, versions, filesystem paths, db names)
//
// Records persist as scrape_items (type "harvest") with synthetic keys,
// so the existing upsert gives write-time dedupe and partial runs keep
// their harvest. GET-only like everything else; every cap is a constant.

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/IloveSinigang666/roastmywebsite/internal/storage"
)

// harvest record kinds.
const (
	hTable   = "table-row"
	hContact = "contact"
	hFile    = "file"
	hKV      = "kv"
	hList    = "list-item" // one <option> of a named select
	hItem    = "item-view" // one captured per-item view page
)

// HarvestRecord is one harvested datum. Kind discriminates; the zero
// fields of the other shapes stay empty.
type HarvestRecord struct {
	Kind        string   `json:"kind"`                 // table-row | contact | file | kv | list-item | item-view
	Type        string   `json:"type,omitempty"`       // contact: email | phone | social
	Source      string   `json:"source"`               // the page it came from
	Label       string   `json:"label,omitempty"`      // kv: the label; list-item: option text
	Value       string   `json:"value,omitempty"`      // contact / kv value
	ID          string   `json:"id,omitempty"`         // list-item / item-view: the item id
	List        string   `json:"list,omitempty"`       // list-item: the select name
	Context     string   `json:"context,omitempty"`    // provenance window
	Fields      []HField `json:"fields,omitempty"`     // table-row: column -> value
	URL         string   `json:"url,omitempty"`        // file / item-view: the document URL
	Code        int      `json:"code,omitempty"`       // item-view: response status
	Ext         string   `json:"ext,omitempty"`        // file: extension
	Size        int64    `json:"size_bytes,omitempty"` // file: from the listing
	Modified    string   `json:"last_modified,omitempty"`
	ContentType string   `json:"content_type,omitempty"` // file: from the download
	Mined       string   `json:"mined,omitempty"`        // document metadata (opt-in download)
	Sources     []string `json:"sources,omitempty"`      // grouped contacts: every page it appeared on
}

// HField is one table cell bound to its column name.
type HField struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// docExts are the extensions worth cataloging as documents. Assets
// outside this set (images, fonts) stay digest-only — the dump already
// records them as links.
var docExts = map[string]bool{
	".pdf": true, ".doc": true, ".docx": true, ".xls": true, ".xlsx": true,
	".ppt": true, ".pptx": true, ".zip": true, ".rar": true, ".7z": true,
	".tar": true, ".gz": true, ".sql": true, ".bak": true, ".csv": true,
	".psd": true, ".mdb": true, ".accdb": true,
}

// kvRe harvests label:value leakage from page text and comments. Labels
// are infrastructure-shaped on purpose; credential-shaped values belong
// to the bundle stage's secret patterns, not here.
var kvRe = regexp.MustCompile(`(?i)\b(host\s*name|hostname|server\s*name|server|db\s*name|database|dbname|dsn|document\s*root|root\s*dir|base\s*dir|upload\s*dir|install\s*path|version|build)\s*[:=]\s*([^\s<>"']{2,80})`)

// listingDateRe / listingSizeRe pull best-effort metadata from
// directory-listing rows (Apache autoindex and friends).
var (
	listingDateRe = regexp.MustCompile(`(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2})(:\d{2})?`)
	listingSizeRe = regexp.MustCompile(`>\s*(\d+(?:\.\d+)?)\s*([KMG]?)B?\s*<`)
)

// harvest counters live on the Run (mu-guarded) — caps are per run.
type harvestCounters struct {
	rows    int
	records int
	files   int
	lists   int // list-item records (maxListItems)
	views   int // captured per-item views (maxCollectionHits)
}

// saveHarvest upserts one record under its synthetic key, enforcing the
// run caps. Returns false when a cap said stop.
func (r *Run) saveHarvest(key string, rec HarvestRecord, hc *harvestCounters) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if hc == nil {
		return false
	}
	switch rec.Kind {
	case hTable:
		if hc.rows >= maxHarvestRows || hc.records >= maxHarvestRecords {
			return false
		}
		hc.rows++
	case hFile:
		if hc.files >= maxFileCatalog || hc.records >= maxHarvestRecords {
			return false
		}
		hc.files++
	case hItem:
		if hc.views >= maxCollectionHits {
			return false
		}
		hc.views++
	case hList:
		if hc.lists >= maxListItems {
			return false
		}
		hc.lists++
	default:
		if hc.records >= maxHarvestRecords {
			return false
		}
	}
	hc.records++
	return true
}

// harvestPage extracts data from one captured page and persists the
// records. body is the raw HTML (for listing metadata); page is the
// digest (tables, contacts, links).
func (r *Run) harvestPage(u string, page *Page, body []byte, hc *harvestCounters) {
	// 1. table rows -> records
	for ti, t := range page.Tables {
		for ri, row := range t.Rows {
			rec := HarvestRecord{Kind: hTable, Source: u, Fields: rowFields(t, row, ri)}
			key := fmt.Sprintf("row|%s|%d:%d", u, ti, ri)
			if r.saveHarvest(key, rec, hc) {
				b, _ := json.Marshal(rec)
				_ = r.store.SaveScrapeItem(r.id, "harvest", key, b)
			}
		}
	}

	// 2. contacts (occurrence rows; read-time grouping merges sources)
	addContact := func(typ, val, ctx string) {
		val = strings.TrimSpace(val)
		if val == "" {
			return
		}
		rec := HarvestRecord{Kind: hContact, Type: typ, Source: u, Value: val, Context: truncate(ctx, 200)}
		key := fmt.Sprintf("contact|%s|%s|%s", typ, val, u)
		if r.saveHarvest(key, rec, hc) {
			b, _ := json.Marshal(rec)
			_ = r.store.SaveScrapeItem(r.id, "harvest", key, b)
		}
	}
	for _, e := range page.Emails {
		addContact("email", e.Value, e.Context)
	}
	for _, p := range page.Phones {
		addContact("phone", p.Value, p.Context)
	}
	for _, s := range page.Socials {
		addContact("social", s, "")
	}

	// 3. files: doc-extension links + everything on a directory listing
	isListing := strings.Contains(strings.ToLower(page.Title), "index of")
	raw := string(body)
	for _, l := range page.Links {
		if l.Kind != "asset" || !l.Internal {
			continue
		}
		ext := strings.ToLower(path.Ext(l.Href))
		if !docExts[ext] && !isListing {
			continue
		}
		rec := HarvestRecord{Kind: hFile, Source: u, URL: l.Href, Ext: ext}
		if isListing {
			rec.Size, rec.Modified = listingMeta(raw, l.Href)
		}
		key := "file|" + l.Href
		if r.saveHarvest(key, rec, hc) {
			b, _ := json.Marshal(rec)
			_ = r.store.SaveScrapeItem(r.id, "harvest", key, b)
		}
	}

	// 4. select options as list items — on databanks and old PHP apps a
	// dropdown IS the item list (printexam.php's examid holds ~1900 exams)
	for _, s := range page.Selects {
		if len(s.Options) == 0 {
			continue
		}
		for _, o := range s.Options {
			if o.Value == "" {
				continue
			}
			rec := HarvestRecord{Kind: hList, Source: u, List: s.Name, ID: o.Value, Label: o.Label}
			key := fmt.Sprintf("list|%s|%s|%s", s.Name, o.Value, u)
			if r.saveHarvest(key, rec, hc) {
				b, _ := json.Marshal(rec)
				_ = r.store.SaveScrapeItem(r.id, "harvest", key, b)
			}
		}
	}

	// 5. kv leakage from text + comments
	sweep := func(s string) {
		for _, m := range kvRe.FindAllStringSubmatch(s, maxKVPerPage) {
			label, val := strings.ToLower(strings.TrimSpace(m[1])), strings.TrimSpace(m[2])
			rec := HarvestRecord{Kind: hKV, Source: u, Label: label, Value: truncate(val, 120)}
			key := fmt.Sprintf("kv|%s|%s|%s", label, rec.Value, u)
			if r.saveHarvest(key, rec, hc) {
				b, _ := json.Marshal(rec)
				_ = r.store.SaveScrapeItem(r.id, "harvest", key, b)
			}
		}
	}
	sweep(strings.Join(page.Comments, "\n"))
	// the digest's text is summarized; sweep the raw body's visible shape
	// instead: strip tags crudely, the regex wants label:value pairs that
	// survive markup boundaries
	sweep(stripTags(raw))
}

// rowFields binds a row's cells to the table's header names (positional
// names when the table had no <th> header row).
func rowFields(t Table, row []string, ri int) []HField {
	out := make([]HField, 0, len(row))
	for ci, cell := range row {
		name := ""
		if ci < len(t.Headers) {
			name = t.Headers[ci]
		}
		if name == "" {
			name = "col" + strconv.Itoa(ci+1)
		}
		out = append(out, HField{Name: name, Value: cell})
	}
	return out
}

// listingMeta best-effort parses the size/date Apache-style listing rows
// print right after a file link. Zero values = not found; honest.
func listingMeta(body, href string) (int64, string) {
	name := path.Base(href)
	if name == "" || name == "/" {
		return 0, ""
	}
	i := strings.Index(body, `>`+name+`<`)
	if i < 0 {
		i = strings.Index(body, `"`+name+`"`)
	}
	if i < 0 {
		return 0, ""
	}
	window := body[i:]
	if len(window) > 400 {
		window = window[:400]
	}
	var size int64
	if m := listingSizeRe.FindStringSubmatch(window); m != nil {
		f, _ := strconv.ParseFloat(m[1], 64)
		switch m[2] {
		case "K":
			f *= 1024
		case "M":
			f *= 1024 * 1024
		case "G":
			f *= 1024 * 1024 * 1024
		}
		size = int64(f)
	}
	mod := ""
	if m := listingDateRe.FindStringSubmatch(window); m != nil {
		mod = m[1]
	}
	return size, mod
}

// stripTags removes markup so the kv regex can see label:value pairs;
// tags become spaces so adjacent values never fuse.
func stripTags(s string) string {
	var b strings.Builder
	depth := 0
	for _, r := range s {
		switch {
		case r == '<':
			depth++
			b.WriteByte(' ')
		case r == '>':
			if depth > 0 {
				depth--
			}
			b.WriteByte(' ')
		case depth == 0:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// ---- opt-in document downloads -------------------------------------------

// mineableExts are the document types the metadata miners understand.
// Downloads exist FOR the mining — a PNG or a 19MB PSD yields nothing,
// so the download stage skips everything else (they stay cataloged).
var mineableExts = map[string]bool{
	".pdf": true, ".doc": true, ".docx": true, ".xls": true,
	".xlsx": true, ".ppt": true, ".pptx": true,
}

// stageHarvestDownloads fetches cataloged documents (opt-in), mines their
// metadata, and updates the file records. GETs only, per-file cap, the
// run's byte ceiling still applies through addBytes.
func (r *Run) stageHarvestDownloads() {
	items, err := r.store.ListScrapeItems(r.id, "harvest")
	if err != nil {
		return
	}
	downloaded := 0
	for _, it := range items {
		if r.ctx.Err() != nil || downloaded >= maxDocDownloads {
			return
		}
		var rec HarvestRecord
		if json.Unmarshal([]byte(it.Data), &rec) != nil || rec.Kind != hFile || rec.Mined != "" {
			continue
		}
		if !mineableExts[strings.ToLower(rec.Ext)] {
			continue // nothing to mine in an image/archive/db dump
		}
		if rec.Size > maxDocDownloadMB*1024*1024 {
			continue // known-oversize: never fetched
		}
		r.setCurrent(rec.URL)
		probe, err := r.client.Get(r.ctx, rec.URL, r.baseHeaders())
		if err != nil || probe.Status >= 400 {
			continue // honest miss: the catalog entry stays as-is
		}
		r.addBytes(int64(len(probe.Body)))
		downloaded++
		rec.ContentType = probe.Headers.Get("Content-Type")
		rec.Mined = mineDocument([]byte(probe.Body))
		b, _ := json.Marshal(rec)
		_ = r.store.SaveScrapeItem(r.id, "harvest", it.URL, b)
	}
}

// mineDocument extracts creator/title metadata from a downloaded
// document: PDF info objects (uncompressed only — honest best-effort)
// and Office core properties (docProps/core.xml inside the zip).
func mineDocument(body []byte) string {
	var found []string
	add := func(k, v string) {
		v = strings.TrimSpace(v)
		if v != "" {
			found = append(found, k+": "+truncate(v, 100))
		}
	}
	switch {
	case bytes.HasPrefix(body, []byte("%PDF")):
		for _, re := range []struct {
			re  *regexp.Regexp
			key string
		}{
			{regexp.MustCompile(`/Author\s*\(([^)]{0,120})\)`), "author"},
			{regexp.MustCompile(`/Title\s*\(([^)]{0,160})\)`), "title"},
			{regexp.MustCompile(`/Producer\s*\(([^)]{0,120})\)`), "producer"},
		} {
			if m := re.re.FindSubmatch(body); m != nil {
				add(re.key, string(m[1]))
			}
		}
	case bytes.HasPrefix(body, []byte("PK\x03\x04")):
		if zr, err := zip.NewReader(bytes.NewReader(body), int64(len(body))); err == nil {
			for _, f := range zr.File {
				if f.Name != "docProps/core.xml" {
					continue
				}
				if rc, err := f.Open(); err == nil {
					var buf bytes.Buffer
					_, _ = buf.ReadFrom(rc)
					_ = rc.Close()
					xml := buf.String()
					for _, tag := range []string{"dc:creator", "cp:lastModifiedBy", "dc:title"} {
						if m := regexp.MustCompile(`<` + tag + `>([^<]{0,120})</` + tag + `>`).FindStringSubmatch(xml); m != nil {
							add(tag, m[1])
						}
					}
				}
				break
			}
		}
	}
	return strings.Join(found, " · ")
}

// ---- read-time aggregation (API + exports share this shape) --------------

// HarvestReport groups a run's harvest items for the console and the
// exports. Grouping happens at read time so occurrence rows (a contact
// seen on five pages) merge into one record with every source listed.
type HarvestReport struct {
	Contacts []HarvestRecord `json:"contacts,omitempty"`
	Files    []HarvestRecord `json:"files,omitempty"`
	Rows     []HarvestRecord `json:"rows,omitempty"`
	KV       []HarvestRecord `json:"kv,omitempty"`
	Lists    []HarvestRecord `json:"lists,omitempty"` // select options seen
	Views    []HarvestRecord `json:"views,omitempty"` // captured per-item views
	Counts   map[string]int  `json:"counts"`
}

// BuildHarvestReport loads and groups a scrape's harvest items. Full
// values — the caller redacts for exports.
func BuildHarvestReport(st *storage.Store, scrapeID string) (*HarvestReport, error) {
	items, err := st.ListScrapeItems(scrapeID, "harvest")
	if err != nil {
		return nil, err
	}
	rep := &HarvestReport{Counts: map[string]int{}}
	contactIdx := map[string]int{} // type|value -> index into Contacts
	kvIdx := map[string]int{}      // label|value -> index into KV
	for _, it := range items {
		var rec HarvestRecord
		if json.Unmarshal([]byte(it.Data), &rec) != nil {
			continue
		}
		switch rec.Kind {
		case hContact:
			k := rec.Type + "|" + rec.Value
			if i, ok := contactIdx[k]; ok {
				if !containsStr(rep.Contacts[i].Sources, rec.Source) {
					rep.Contacts[i].Sources = append(rep.Contacts[i].Sources, rec.Source)
				}
			} else {
				rec.Sources = []string{rec.Source}
				contactIdx[k] = len(rep.Contacts)
				rep.Contacts = append(rep.Contacts, rec)
			}
		case hFile:
			rep.Files = append(rep.Files, rec)
		case hTable:
			rep.Rows = append(rep.Rows, rec)
		case hKV:
			k := rec.Label + "|" + rec.Value
			if i, ok := kvIdx[k]; ok {
				if !containsStr(rep.KV[i].Sources, rec.Source) {
					rep.KV[i].Sources = append(rep.KV[i].Sources, rec.Source)
				}
			} else {
				rec.Sources = []string{rec.Source}
				kvIdx[k] = len(rep.KV)
				rep.KV = append(rep.KV, rec)
			}
		case hList:
			rep.Lists = append(rep.Lists, rec)
		case hItem:
			rep.Views = append(rep.Views, rec)
		}
	}
	rep.Counts[hContact] = len(rep.Contacts)
	rep.Counts[hFile] = len(rep.Files)
	rep.Counts[hTable] = len(rep.Rows)
	rep.Counts[hKV] = len(rep.KV)
	rep.Counts[hList] = len(rep.Lists)
	rep.Counts[hItem] = len(rep.Views)
	sortHarvest(rep)
	return rep, nil
}

// sortHarvest gives the report a stable, scannable order.
func sortHarvest(rep *HarvestReport) {
	sort.Slice(rep.Files, func(i, j int) bool { return rep.Files[i].URL < rep.Files[j].URL })
	sort.Slice(rep.KV, func(i, j int) bool {
		if rep.KV[i].Label != rep.KV[j].Label {
			return rep.KV[i].Label < rep.KV[j].Label
		}
		return rep.KV[i].Value < rep.KV[j].Value
	})
	sort.Slice(rep.Contacts, func(i, j int) bool {
		if rep.Contacts[i].Type != rep.Contacts[j].Type {
			return rep.Contacts[i].Type < rep.Contacts[j].Type
		}
		return rep.Contacts[i].Value < rep.Contacts[j].Value
	})
	sort.Slice(rep.Lists, func(i, j int) bool {
		if rep.Lists[i].List != rep.Lists[j].List {
			return rep.Lists[i].List < rep.Lists[j].List
		}
		return rep.Lists[i].ID < rep.Lists[j].ID
	})
	sort.Slice(rep.Views, func(i, j int) bool {
		if rep.Views[i].ID != rep.Views[j].ID {
			return rep.Views[i].ID < rep.Views[j].ID
		}
		return rep.Views[i].URL < rep.Views[j].URL
	})
}

func containsStr(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
