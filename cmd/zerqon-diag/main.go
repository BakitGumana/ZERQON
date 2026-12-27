// Throwaway diagnostic: dump the latest v2 task's findings, intents and
// pass summaries so a duplicate-findings report can be verified against
// real data. Not part of the product; deleted after use.
package main

import (
	"context"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/IloveSinigang666/zerqon/internal/evidence"
	"github.com/IloveSinigang666/zerqon/internal/storage"
)

func main() {
	st, err := storage.Open()
	if err != nil {
		fmt.Println("open:", err)
		os.Exit(1)
	}
	defer st.Close()
	ctx := context.Background()

	scans, err := st.ListScans(10)
	if err != nil {
		fmt.Println("scans:", err)
		os.Exit(1)
	}
	if len(scans) == 0 {
		fmt.Println("no scans")
		return
	}
	taskID := scans[0].ID
	fmt.Printf("latest task: %s target=%s status=%s\n\n", taskID, scans[0].Target, scans[0].Status)

	ev := evidence.NewPostgresStore(st.SQL())
	findings, err := ev.ListFindings(ctx, taskID, 100)
	if err != nil {
		fmt.Println("findings:", err)
		os.Exit(1)
	}
	fmt.Printf("evidence findings: %d\n", len(findings))
	byTitle := map[string]int{}
	for i, f := range findings {
		byTitle[f.Title]++
		if i < 20 {
			fmt.Printf("  [%d] module=%s verdict=%s fp=%s... %s\n", i, f.Module, f.Verdict, f.Fingerprint[:12], f.Title)
		}
	}
	dupTitles := 0
	for t, n := range byTitle {
		if n > 1 {
			dupTitles++
			if dupTitles <= 5 {
				fmt.Printf("  DUP x%d: %s\n", n, t)
				for _, f := range findings {
					if f.Title == t {
						fmt.Printf("    row %s url=%q fp=%s\n", f.ID[:8], f.URL, f.Fingerprint[:12])
					}
				}
			}
		}
	}
	fmt.Printf("distinct titles: %d, titles with duplicates: %d\n\n", len(byTitle), dupTitles)

	// One-time duplicate collapse (Phase 5.3 fix): rows sharing the
	// module-independent identity (url + title) are the same finding
	// re-reported by another pass (the pre-fix module embedded the intent
	// id, so every copy got its own fingerprint). Keep the EARLIEST per
	// identity — it carries the original pass's evidence — and delete the
	// rest. Requires -clean to run.
	if len(os.Args) > 1 && os.Args[1] == "-clean" {
		keep := map[string]string{} // identity -> finding id to keep
		var del []string
		for _, f := range findings { // ListFindings is newest-first
			id := strings.ToLower(f.URL) + "|" + strings.ToLower(strings.TrimSpace(f.Title))
			if id == "|" {
				continue
			}
			if seen, ok := keep[id]; ok {
				del = append(del, f.ID+"|"+seen)
				continue
			}
			keep[id] = f.ID
		}
		for _, pair := range del {
			parts := strings.SplitN(pair, "|", 2)
			// Direct delete: engine.evidence rows cascade with the finding
			// (finding_id REFERENCES ... ON DELETE CASCADE).
			if _, err := st.SQL().ExecContext(ctx, `DELETE FROM engine.findings WHERE id = $1`, parts[0]); err != nil {
				fmt.Printf("  delete %s: %v\n", parts[0][:8], err)
				continue
			}
			fmt.Printf("  deleted duplicate %s (kept %s)\n", parts[0][:8], parts[1][:8])
		}
		fmt.Printf("cleanup done: %d duplicate row(s) removed\n", len(del))
	} else {
		fmt.Println("(run with -clean to delete duplicate finding rows, keeping the earliest per fingerprint)")
	}

	v1, err := st.ListFindings(taskID)
	if err == nil {
		fmt.Printf("v1 findings: %d\n", len(v1))
		modules := map[string]int{}
		for _, f := range v1 {
			modules[f.Module]++
		}
		var keys []string
		for k := range modules {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Printf("  module=%s x%d\n", k, modules[k])
		}
	}

	// Intents live in engine.intents — read them directly so the pass
	// history is visible alongside the findings.
	rows, err := st.SQL().QueryContext(ctx,
		`SELECT state, objective, COALESCE(result_summary, '') FROM engine.intents WHERE task_id = $1 ORDER BY created_at`, taskID)
	if err == nil {
		defer rows.Close()
		fmt.Printf("\nintents:\n")
		for rows.Next() {
			var state, objective, summary string
			if err := rows.Scan(&state, &objective, &summary); err == nil {
				fmt.Printf("  [%s] %s -> %s\n", state, objective, summary)
			}
		}
	} else {
		fmt.Println("intents query:", err)
	}
}
