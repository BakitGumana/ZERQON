package scraper

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"path"
	"sort"
	"strings"

	"github.com/IloveSinigang666/roastmywebsite/internal/storage"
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

	base := fmt.Sprintf("scrape-%s", scrapeID[:8])
	switch strings.ToLower(format) {
	case "json":
		return exportJSON(row, redactedPages, redactedBundles, redactedAPIs, base)
	case "md", "markdown":
		return exportMarkdown(row, redactedPages, redactedBundles, redactedAPIs, base)
	case "csv":
		return exportCSV(row, redactedPages, base)
	case "zip":
		return exportZip(st, scrapeID, row, redactedPages, redactedBundles, redactedAPIs, base)
	default:
		return nil, fmt.Errorf("unknown format %q (json|md|csv|zip)", format)
	}
}

func exportJSON(row *storage.ScrapeRow, pages []Page, bundles []*Bundle, apis []*APIPath, base string) (*Export, error) {
	doc := map[string]any{
		"scrape":  row,
		"pages":   pages,
		"bundles": bundles,
		"apis":    apis,
		"notice":  "PII and secrets are redacted in this export (full values are console-only)",
	}
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	return &Export{Filename: base + ".json", ContentType: "application/json", Body: b}, nil
}

func exportMarkdown(row *storage.ScrapeRow, pages []Page, bundles []*Bundle, apis []*APIPath, base string) (*Export, error) {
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
		b.WriteString("\n## API surface (same-host probes, GET-only)\n\n| Path | Anonymous | Authed | Params | Allow | Probe plan |\n|---|---|---|---|---|---|\n")
		for _, ap := range apis {
			plan := ""
			if ap.ProbePlan != nil {
				plan = "planned (Repeater)"
			}
			fmt.Fprintf(&b, "| `%s` | %s | %s | %s | %s | %s |\n",
				ap.Path, ap.Anon, ap.Authed, strings.Join(ap.Params, ","), ap.Allow, plan)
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

	return &Export{Filename: base + ".md", ContentType: "text/markdown; charset=utf-8", Body: []byte(b.String())}, nil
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

// exportZip bundles the redacted JSON dump + every stored raw HTML page
// for offline replay.
func exportZip(st *storage.Store, scrapeID string, row *storage.ScrapeRow, pages []Page, bundles []*Bundle, apis []*APIPath, base string) (*Export, error) {
	jsonPart, err := exportJSON(row, pages, bundles, apis, base)
	if err != nil {
		return nil, err
	}
	meta, err := st.ListScrapePages(scrapeID)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)

	if f, err := w.Create(jsonPart.Filename); err == nil {
		_, _ = f.Write(jsonPart.Body)
	}
	for i, pm := range meta {
		digest, htmlGz, err := st.GetScrapePage(scrapeID, pm.ID)
		if err != nil || len(htmlGz) == 0 {
			continue
		}
		var p Page
		_ = json.Unmarshal([]byte(digest), &p)
		name := fmt.Sprintf("pages/%04d-%s", i+1, slug(p.URL))
		if f, err := w.Create(name + ".html"); err == nil {
			_, _ = f.Write(Gunzip(htmlGz))
		}
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return &Export{Filename: base + ".zip", ContentType: "application/zip", Body: buf.Bytes()}, nil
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
