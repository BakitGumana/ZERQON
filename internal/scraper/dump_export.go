package scraper

// The dump dataset export (reconn methodology, final step): every row the
// dump stage collected, merged per entity and delivered as a working
// dataset. This is the operator's full-values download - the standard
// scrape exports stay redacted; THIS one is the point of the dump.

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/IloveSinigang666/zerqon/internal/storage"
)

// BuildDumpExport merges every dump:<entity> item into per-entity datasets
// and renders them. csv = one ZIP with a UTF-8-BOM CSV per entity; jsonl =
// one JSON Lines file with every row tagged by entity. Rows are ordered by
// their dump page (skip) and deduped on the row's id field.
func BuildDumpExport(st *storage.Store, scrapeID, format string) (*Export, error) {
	switch strings.ToLower(format) {
	case "csv", "jsonl":
	default:
		return nil, fmt.Errorf("unknown format %q (csv|jsonl)", format)
	}
	items, err := st.ListScrapeItems(scrapeID, "")
	if err != nil {
		return nil, err
	}

	// group dump pages by entity, ordered by skip
	type dumpSet struct {
		skips []int
		pages map[int][]map[string]any
	}
	sets := map[string]*dumpSet{}
	for _, it := range items {
		if !strings.HasPrefix(it.Type, "dump:") {
			continue
		}
		entity := strings.TrimPrefix(it.Type, "dump:")
		if it.URL == "sizing" {
			continue // the above-cap sizing note is not data
		}
		var page struct {
			Skip int              `json:"skip"`
			Rows []map[string]any `json:"rows"`
		}
		if err := json.Unmarshal([]byte(it.Data), &page); err != nil || len(page.Rows) == 0 {
			continue
		}
		set, ok := sets[entity]
		if !ok {
			set = &dumpSet{pages: map[int][]map[string]any{}}
			sets[entity] = set
		}
		set.skips = append(set.skips, page.Skip)
		set.pages[page.Skip] = page.Rows
	}
	if len(sets) == 0 {
		return nil, fmt.Errorf("no dumped collections stored for this scrape")
	}

	// merge each entity: page order by skip, dedupe on the row id
	type merged struct {
		entity string
		rows   []map[string]any
	}
	var mergedSets []merged
	for entity, set := range sets {
		sort.Ints(set.skips)
		seen := map[string]bool{}
		rows := make([]map[string]any, 0, 64)
		for _, skip := range set.skips {
			for _, row := range set.pages[skip] {
				id, _ := row["id"].(string)
				key := id
				if key == "" {
					key = fmt.Sprint(row)
				}
				if seen[key] {
					continue
				}
				seen[key] = true
				rows = append(rows, row)
			}
		}
		mergedSets = append(mergedSets, merged{entity: entity, rows: rows})
	}
	sort.Slice(mergedSets, func(i, j int) bool { return mergedSets[i].entity < mergedSets[j].entity })

	base := fmt.Sprintf("scrape-%s-dump", scrapeID[:8])
	if strings.ToLower(format) == "jsonl" {
		var buf bytes.Buffer
		total := 0
		for _, set := range mergedSets {
			for _, row := range set.rows {
				row["_entity"] = set.entity
				line, err := json.Marshal(row)
				row["_entity"] = nil
				if err != nil {
					continue
				}
				buf.Write(line)
				buf.WriteByte('\n')
				total++
			}
		}
		return &Export{
			Filename:    base + ".jsonl",
			ContentType: "application/x-ndjson",
			Body:        buf.Bytes(),
		}, nil
	}

	// csv: one UTF-8-BOM file per entity, zipped
	zipBuf := &bytes.Buffer{}
	zw := zip.NewWriter(zipBuf)
	total := 0
	for _, set := range mergedSets {
		// stable column union, first-seen order
		var cols []string
		seenCol := map[string]bool{}
		for _, row := range set.rows {
			for k := range row {
				if k == "_entity" || !seenCol[k] {
					seenCol[k] = true
					cols = append(cols, k)
				}
			}
		}
		sort.Strings(cols[1:]) // id first, the rest alphabetical
		var buf bytes.Buffer
		buf.Write([]byte{0xEF, 0xBB, 0xBF}) // UTF-8 BOM: Excel-safe
		buf.WriteString(csvHeader(cols) + "\r\n")
		for _, row := range set.rows {
			vals := make([]string, len(cols))
			for i, c := range cols {
				vals[i] = csvCell(fmt.Sprint(row[c]))
			}
			buf.WriteString(strings.Join(vals, ",") + "\r\n")
		}
		total += len(set.rows)
		f, err := zw.Create(fmt.Sprintf("%s.csv", sanitizeFile(set.entity)))
		if err != nil {
			return nil, err
		}
		if _, err := f.Write(buf.Bytes()); err != nil {
			return nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return &Export{
		Filename:    fmt.Sprintf("%s-%d-rows.zip", base, total),
		ContentType: "application/zip",
		Body:        zipBuf.Bytes(),
	}, nil
}

// csvHeader escapes a header row.
func csvHeader(cols []string) string {
	out := make([]string, len(cols))
	for i, c := range cols {
		out[i] = csvCell(c)
	}
	return strings.Join(out, ",")
}

// csvCell quotes a value when it contains a comma, quote or newline,
// doubling embedded quotes (RFC 4180).
func csvCell(v string) string {
	if strings.ContainsAny(v, ",\"\n\r") {
		return `"` + strings.ReplaceAll(v, `"`, `""`) + `"`
	}
	return v
}

// sanitizeFile keeps a filename filesystem-safe.
func sanitizeFile(name string) string {
	return strings.Map(func(r rune) rune {
		switch r {
		case '/', '\\', ':', '*', '?', '"', '<', '>', '|', ' ':
			return '_'
		}
		return r
	}, name)
}
