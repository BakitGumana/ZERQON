package web

// The corpus import route: dry-run previews never write, a real import
// lands canonical assets in the task's graph, and containment is honored.

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestV2ImportAssetsRoute(t *testing.T) {
	srv, gs, _, _ := newV2Server(t)

	run := func(body string) (int, map[string]any) {
		req := httptest.NewRequest(http.MethodPost, "/api/v2/tasks/task-imp/import-assets", bytes.NewReader([]byte(body)))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		res := rec.Result()
		var out map[string]any
		_ = json.NewDecoder(res.Body).Decode(&out)
		res.Body.Close()
		return res.StatusCode, out
	}

	// Dry run: classifies without writing.
	status, out := run(`{"assets":["app.example.com","https://app.example.com:8443/admin","garbage nope"],"dry_run":true,"contain":["example.com"]}`)
	if status != http.StatusOK {
		t.Fatalf("dry run = %d (%v)", status, out)
	}
	if out["created"].(float64) != 2 || out["invalid"].(float64) != 1 {
		t.Fatalf("dry report: %v", out)
	}
	assets, err := gs.Assets(t.Context(), "")
	if err != nil || len(assets) != 0 {
		t.Fatalf("dry run wrote assets: %d %v", len(assets), err)
	}

	// Real import: the same corpus lands canonical assets.
	status, out = run(`{"text":"app.example.com\nhttps://app.example.com:8443/admin\n# note","contain":["example.com"]}`)
	if status != http.StatusOK || out["created"].(float64) != 2 {
		t.Fatalf("import = %d (%v)", status, out)
	}
	assets, err = gs.Assets(t.Context(), "")
	if err != nil || len(assets) == 0 {
		t.Fatalf("assets: %d %v", len(assets), err)
	}
	var kinds []string
	for _, a := range assets {
		kinds = append(kinds, string(a.Kind))
	}
	if !strings.Contains(strings.Join(kinds, ","), "endpoint") {
		t.Fatalf("endpoint not imported: %v", assets)
	}

	// Re-import: duplicates, not new rows.
	status, out = run(`{"text":"app.example.com"}`)
	if status != http.StatusOK || out["duplicate"].(float64) != 1 || out["created"].(float64) != 0 {
		t.Fatalf("re-import = %d (%v)", status, out)
	}

	// Empty body and over-cap batch are clean 400s.
	if status, _ = run(`{}`); status != http.StatusBadRequest {
		t.Fatalf("empty import = %d", status)
	}
	big := `{"assets":[` + strings.Repeat(`"a.example.com",`, 5001) + `"b.example.com"]}`
	if status, _ = run(big); status != http.StatusBadRequest {
		t.Fatalf("over-cap import = %d", status)
	}
}
