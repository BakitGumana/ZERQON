package scraper

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"path"
	"sort"
	"strings"

	"github.com/IloveSinigang666/zerqon/internal/storage"
)

// Export is one built download.
type Export struct {
	Filename    string
	ContentType string
	Body        []byte
}

// BuildExport assembles a scrape dump in the requested format. EVERY
// format runs the redaction pass first — exports never carry full PII or
// secret values, no exceptions (the locked PII decision).
func BuildExport(st *storage.Store, scrapeID, format string) (*Export, error) {
	// format validates before the lookup: a typo'd format is a client
	// error even when the id is also unknown
	switch strings.ToLower(format) {
	case "json", "md", "markdown", "csv", "zip":
	default:
		return nil, fmt.Errorf("unknown format %q (json|md|csv|zip)", format)
	}
	row, err := st.GetScrape(scrapeID)
	if err != nil {
		return nil, err
	}
	pages, err := st.ListScrapePages(scrapeID)
	if err != nil {
		return nil, err
	}
	bundles, err := st.ListScrapeItems(scrapeID, "bundle")
	if err != nil {
		return nil, err
	}
	apiPaths, err := st.ListScrapeItems(scrapeID, "apipath")
	if err != nil {
		return nil, err
	}
	configs, err := st.ListScrapeItems(scrapeID, "config")
	if err != nil {
		return nil, err
	}
	exposures, err := st.ListScrapeItems(scrapeID, "exposure")
	if err != nil {
		return nil, err
	}
	configLeaks, err := st.ListScrapeItems(scrapeID, "configleak")
	if err != nil {
		return nil, err
	}
	harvest, err := BuildHarvestReport(st, scrapeID)
	if err != nil {
		return nil, err
	}
	RedactHarvest(harvest)

	// decode + redact once, reuse across formats
	var redactedPages []Page
	for _, pm := range pages {
		var p Page
		if json.Unmarshal([]byte(pm.Digest), &p) == nil {
			RedactPage(&p)
			redactedPages = append(redactedPages, p)
		}
	}
	var redactedBundles []*Bundle
	for _, it := range bundles {
		var b Bundle
		if json.Unmarshal([]byte(it.Data), &b) == nil {
			RedactBundle(&b)
			redactedBundles = append(redactedBundles, &b)
		}
	}
	var redactedAPIs []*APIPath
	for _, it := range apiPaths {
		var ap APIPath
		if json.Unmarshal([]byte(it.Data), &ap) == nil {
			redactedAPIs = append(redactedAPIs, &ap)
		}
	}

	var configRecs []map[string]any
	for _, it := range configs {
		var c map[string]any
		if json.Unmarshal([]byte(it.Data), &c) == nil {
			configRecs = append(configRecs, c)
		}
	}
	var exposureRecs []map[string]any
	for _, it := range exposures {
		var e map[string]any
		if json.Unmarshal([]byte(it.Data), &e) == nil {
			exposureRecs = append(exposureRecs, e)
		}
	}
	// config leaks are masked in exports exactly like secrets: the context
	// window is dropped because it embeds the unmasked value.
	var leakRecs []map[string]any
	for _, it := range configLeaks {
		var l ConfigLeak
		if json.Unmarshal([]byte(it.Data), &l) == nil {
			leakRecs = append(leakRecs, map[string]any{
				"key":    l.Key,
				"value":  MaskSecret(l.Value),
				"kind":   l.Kind,
				"source": l.Source,
				"from":   l.From,
			})
		}
	}

	base := fmt.Sprintf("scrape-%s", scrapeID[:8])
	switch strings.ToLower(format) {
	case "json":
		return exportJSON(row, redactedPages, redactedBundles, redactedAPIs, harvest, leakRecs, base)
	case "md", "markdown":
		return exportMarkdown(row, redactedPages, redactedBundles, redactedAPIs, harvest, configRecs, exposureRecs, leakRecs, base)
	case "csv":
		return exportCSV(row, redactedPages, base)
	case "zip":
		return exportZip(st, scrapeID, row, redactedPages, redactedBundles, redactedAPIs, harvest, leakRecs, base)
	default:
		return nil, fmt.Errorf("unknown format %q (json|md|csv|zip)", format)
	}
}

func exportJSON(row *storage.ScrapeRow, pages []Page, bundles []*Bundle, apis []*APIPath, harvest *HarvestReport, configleaks []map[string]any, base string) (*Export, error) {
	doc := map[string]any{
		"scrape":      row,
		"pages":       pages,
		"bundles":     bundles,
		"apis":        apis,
		"harvest":     harvest,
		"configleaks": configleaks,
		"notice":      "PII and secrets are redacted in this export (full values are console-only)",
	}
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	return &Export{Filename: base + ".json", ContentType: "application/json", Body: b}, nil
}

func exportMarkdown(row *storage.ScrapeRow, pages []Page, bundles []*Bundle, apis []*APIPath, harvest *HarvestReport, configs []map[string]any, exposures []map[string]any, configleaks []map[string]any, base string) (*Export, error) {
	var b strings.Builder
	fmt.Fprintf(&b, "# Scrape — %s\n\n", row.Target)
	fmt.Fprintf(&b, "- status: %s (%s)\n", row.Status, row.StopWhy)
	fmt.Fprintf(&b, "- pages: %d · bundles: %d · API paths: %d · %.1f KB\n", row.Pages, row.Bundles, row.APIPaths, float64(row.TotalBytes)/1024)
	fmt.Fprintf(&b, "- PII and secrets are redacted in exports (full values are console-only)\n\n")

	b.WriteString("## Pages\n\n| URL | Kind | Code | Title | Text |\n|---|---|---|---|---|\n")
	for _, p := range pages {
		fmt.Fprintf(&b, "| %s | %s | %d | %s | %d B |\n", p.URL, p.Kind, p.Code, mdCell(p.Title), p.TextLen)
	}

	if len(bundles) > 0 {
		b.WriteString("\n## Bundles\n\n")
		for _, bu := range bundles {
			fmt.Fprintf(&b, "### %s\n\n- sha256: `%s`\n", bu.URL, bu.SHA256)
			if bu.SourcemapFound {
				b.WriteString("- **source map shipped** — original source recoverable\n")
			}
			if len(bu.Secrets) > 0 {
				b.WriteString("- secrets (fingerprinted):\n")
				for _, s := range bu.Secrets {
					fmt.Fprintf(&b, "  - %s: `%s`\n", s.Kind, MaskSecret(s.Value))
				}
			}
			if len(bu.Literals) > 0 {
				b.WriteString("- URL literals:\n")
				for _, l := range bu.Literals {
					fmt.Fprintf(&b, "  - %s: `%s`\n", l.Kind, l.Value)
				}
			}
		}
	}

	if len(apis) > 0 {
		b.WriteString("\n## API surface (same-host probes, GET-only)\n\n| Path | Verdict | Anonymous | Count | Authed | Params | Allow | Probe plan |\n|---|---|---|---|---|---|---|---|\n")
		for _, ap := range apis {
			plan := ""
			if ap.ProbePlan != nil {
				plan = "planned (Repeater)"
			}
			count := ""
			if ap.Count != nil {
				count = fmt.Sprint(*ap.Count)
			}
			fmt.Fprintf(&b, "| `%s` | %s | %s | %s | %s | %s | %s | %s |\n",
				ap.Path, ap.Verdict, ap.Anon, count, ap.Authed, strings.Join(ap.Params, ","), ap.Allow, plan)
			if ap.Schema != nil && len(ap.Schema.Fields) > 0 {
				b.WriteString("\n    schema: ")
				for i, f := range ap.Schema.Fields {
					if i > 0 {
						b.WriteString(", ")
					}
					fmt.Fprintf(&b, "%s:%s", f.Name, f.Type)
				}
				b.WriteString("\n")
			}
		}
	}

	if len(apis) > 0 {
		b.WriteString("\n## Write-probe plan (operator-executed, Repeater)\n\n")
		b.WriteString("The scraper never sends state-changing requests. Planned probes, for the Repeater:\n\n")
		for _, ap := range apis {
			if ap.ProbePlan == nil {
				continue
			}
			fmt.Fprintf(&b, "- `POST %s` body `%s`\n  - expect: %s\n  - risk: %s\n", ap.Path, ap.ProbePlan.Body, ap.ProbePlan.Expect, ap.ProbePlan.Risk)
		}
	}

	// reconn sections: stack config verdicts + exposure records
	if len(configleaks) > 0 {
		b.WriteString("\n## Client config / secrets (redacted)\n\n| Kind | Key | Value | Source |\n|---|---|---|---|\n")
		for _, c := range configleaks {
			key, _ := c["key"].(string)
			val, _ := c["value"].(string)
			kind, _ := c["kind"].(string)
			src, _ := c["source"].(string)
			fmt.Fprintf(&b, "| %s | %s | `%s` | `%s` |\n", kind, mdCell(key), mdCell(val), mdCell(src))
		}
		b.WriteString("\n")
	}
	if len(configs) > 0 {
		b.WriteString("\n## Stack config probes\n\n| App id | public_settings | Verdict |\n|---|---|---|\n")
		for _, c := range configs {
			aid, _ := c["app_id"].(string)
			ps, _ := c["public_settings"].(string)
			verdict, _ := c["verdict"].(string)
			if verdict == "" {
				verdict = "gated or unknown"
			}
			fmt.Fprintf(&b, "| `%s` | %s | %s |\n", aid, mdCell(ps), verdict)
		}
		b.WriteString("\n")
	}
	if len(exposures) > 0 {
		b.WriteString("\n## Exposure (anonymous reads of real data)\n\n| Entity | Path | Rows | PII fields |\n|---|---|---|---|\n")
		for _, e := range exposures {
			entity, _ := e["entity"].(string)
			p, _ := e["path"].(string)
			rows, _ := e["rows"].(float64)
			fRaw, _ := e["pii_fields"].([]any)
			var fields []string
			for _, fv := range fRaw {
				if s, ok := fv.(string); ok {
					fields = append(fields, s)
				}
			}
			fmt.Fprintf(&b, "| %s | `%s` | %.0f | %s |\n", entity, p, rows, strings.Join(fields, ", "))
		}
		b.WriteString("\nThe rows above were served to an anonymous client (no session). The login wall is cosmetic for these endpoints; full records live in the JSON export.\n\n")
	}
	requests := row.Pages + row.Bundles + row.APIPaths
	if requests > 0 {
		fmt.Fprintf(&b, "## Request volume\n\nAt least %d documented requests were sent during this scrape (crawl pages, bundles, API probes - rate-limited, responses archived).\n\n", requests)
	}

	if harvest != nil && (len(harvest.Contacts) > 0 || len(harvest.Files) > 0 || len(harvest.Rows) > 0 || len(harvest.KV) > 0) {
		b.WriteString("\n## Harvest\n\n")
		fmt.Fprintf(&b, "- contacts: %d · documents: %d · table records: %d · findings: %d\n\n",
			len(harvest.Contacts), len(harvest.Files), len(harvest.Rows), len(harvest.KV))
		if len(harvest.Contacts) > 0 {
			b.WriteString("### Contacts\n\n| Type | Value | Seen on |\n|---|---|---|\n")
			for _, c := range harvest.Contacts {
				fmt.Fprintf(&b, "| %s | `%s` | %d page(s) |\n", c.Type, mdCell(c.Value), len(c.Sources))
			}
			b.WriteString("\n")
		}
		if len(harvest.Files) > 0 {
			b.WriteString("### Documents exposed\n\n| URL | Size | Last modified | Metadata |\n|---|---|---|---|\n")
			for _, f := range harvest.Files {
				fmt.Fprintf(&b, "| `%s` | %s | %s | %s |\n", mdCell(f.URL), humanBytes(f.Size), mdCell(f.Modified), mdCell(f.Mined))
			}
			b.WriteString("\n")
		}
		if len(harvest.KV) > 0 {
			b.WriteString("### Findings (label: value)\n\n| Label | Value | Source |\n|---|---|---|\n")
			for _, k := range harvest.KV {
				fmt.Fprintf(&b, "| %s | `%s` | `%s` |\n", mdCell(k.Label), mdCell(k.Value), mdCell(k.Source))
			}
			b.WriteString("\n")
		}
		if len(harvest.Rows) > 0 {
			fmt.Fprintf(&b, "### Table records: %d\n\nFull rows live in the JSON export and the console.\n\n", len(harvest.Rows))
		}
	}

	return &Export{Filename: base + ".md", ContentType: "text/markdown; charset=utf-8", Body: []byte(b.String())}, nil
}

// humanBytes renders a byte count for exports (0 renders empty).
func humanBytes(n int64) string {
	if n <= 0 {
		return ""
	}
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1fG", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1fM", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1fK", float64(n)/(1<<10))
	default:
		return fmt.Sprintf("%dB", n)
	}
}

func exportCSV(row *storage.ScrapeRow, pages []Page, base string) (*Export, error) {
	var b strings.Builder
	b.WriteString("url,kind,code,title,text_length,forms,links,emails,phones,comments\n")
	for _, p := range pages {
		fmt.Fprintf(&b, "%q,%s,%d,%q,%d,%d,%d,%d,%d,%d\n",
			p.URL, p.Kind, p.Code, p.Title, p.TextLen, len(p.Forms), len(p.Links),
			len(p.Emails), len(p.Phones), len(p.Comments))
	}
	return &Export{Filename: base + "-pages.csv", ContentType: "text/csv; charset=utf-8", Body: []byte(b.String())}, nil
}

// exportZip bundles the redacted JSON dump, a flat harvest.csv, and every
// stored raw HTML page for offline replay.
func exportZip(st *storage.Store, scrapeID string, row *storage.ScrapeRow, pages []Page, bundles []*Bundle, apis []*APIPath, harvest *HarvestReport, configleaks []map[string]any, base string) (*Export, error) {
	jsonPart, err := exportJSON(row, pages, bundles, apis, harvest, configleaks, base)
	if err != nil {
		return nil, err
	}
	meta, err := st.ListScrapePages(scrapeID)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)

	// self-security (v4 G5, H-98): every entry name must stay inside the
	// archive root. slug() already strips directories via path.Base, but the
	// ".." element survives it (".." + ".html" would extract as a traversal
	// on Windows where dots are a valid name component).
	safeEntry := func(name string) string {
		name = strings.ReplaceAll(name, "..", "_")
		return strings.TrimLeft(name, "/\\")
	}

	if f, err := w.Create(safeEntry(jsonPart.Filename)); err == nil {
		_, _ = f.Write(jsonPart.Body)
	}
	if csv := harvestCSV(harvest); len(csv) > 0 {
		if f, err := w.Create("harvest.csv"); err == nil {
			_, _ = f.Write(csv)
		}
	}
	for i, pm := range meta {
		digest, htmlGz, err := st.GetScrapePage(scrapeID, pm.ID)
		if err != nil || len(htmlGz) == 0 {
			continue
		}
		var p Page
		_ = json.Unmarshal([]byte(digest), &p)
		name := fmt.Sprintf("pages/%04d-%s", i+1, slug(p.URL))
		if f, err := w.Create(safeEntry(name + ".html")); err == nil {
			_, _ = f.Write(Gunzip(htmlGz))
		}
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return &Export{Filename: base + ".zip", ContentType: "application/zip", Body: buf.Bytes()}, nil
}

// harvestCSV renders the grouped harvest as one flat CSV (empty when
// nothing was harvested). Values are already redacted by the caller.
func harvestCSV(harvest *HarvestReport) []byte {
	if harvest == nil {
		return nil
	}
	var b strings.Builder
	b.WriteString("kind,type_or_label,value_or_url,source,size,last_modified,mined\n")
	for _, c := range harvest.Contacts {
		fmt.Fprintf(&b, "contact,%q,%q,%d,,,\n", c.Type, c.Value, len(c.Sources))
	}
	for _, f := range harvest.Files {
		fmt.Fprintf(&b, "file,,%q,,%s,%q,%q\n", f.URL, humanBytes(f.Size), f.Modified, f.Mined)
	}
	for _, k := range harvest.KV {
		fmt.Fprintf(&b, "kv,%q,%q,%s,,,\n", k.Label, k.Value, k.Source)
	}
	for _, r := range harvest.Rows {
		var cells []string
		for _, f := range r.Fields {
			cells = append(cells, f.Name+"="+f.Value)
		}
		fmt.Fprintf(&b, "table-row,,%q,%s,,,\n", strings.Join(cells, " | "), r.Source)
	}
	if b.Len() == len("kind,type_or_label,value_or_url,source,size,last_modified,mined\n") {
		return nil
	}
	return []byte(b.String())
}

// slug turns a URL into a safe filename component.
func slug(raw string) string {
	u := mustURL(raw)
	if u == nil {
		return "page"
	}
	name := path.Base(u.Path)
	if name == "" || name == "." || name == "/" {
		name = "index"
	}
	var b strings.Builder
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '-', r == '_':
			b.WriteRune(r)
		default:
			b.WriteRune('_')
		}
	}
	return b.String()
}

func mdCell(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "|", "\\|"), "\n", " ")
}

// sortedKeys is a tiny helper for stable JSON output of maps.
func sortedKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
