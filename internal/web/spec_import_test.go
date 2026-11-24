package web

// C11 endpoint tests: spec import (stored as the workspace's spec_json,
// secrets surfaced as hints) and Repeater templates (saved shape → agent
// seed list).

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

func TestSpecImportStoresAndRedacts(t *testing.T) {
	api, st := wsTestServer(t)

	resp, out := doJSON(t, "POST", api.URL+"/api/workspaces", map[string]string{"name": "Intake"})
	if resp.StatusCode != 201 {
		t.Fatalf("create workspace: %d %v", resp.StatusCode, out)
	}
	id, _ := out["id"].(string)

	doc := `{"log": {"entries": [
		{"request": {"method": "GET", "url": "https://acme.test/admin",
			"headers": [{"name": "Cookie", "value": "sid=SECRETVALUE"}]}}
	]}}`
	resp, out = doJSON(t, "POST", api.URL+"/api/workspaces/"+id+"/import",
		map[string]string{"format": "har", "content": doc})
	if resp.StatusCode != 200 {
		t.Fatalf("import: %d %v", resp.StatusCode, out)
	}
	if out["imported"] != float64(1) {
		t.Fatalf("imported = %v, want 1", out["imported"])
	}
	notes, _ := out["auth_notes"].([]any)
	if len(notes) != 1 {
		t.Fatalf("auth_notes = %v, want one hint", out["auth_notes"])
	}
	// the raw doc is stored, but the *hint* is what reaches the UI
	wrapper, err := st.WorkspaceSpec(id)
	if err != nil || wrapper == "" {
		t.Fatalf("spec not stored: %q %v", wrapper, err)
	}
	if strings.Contains(wrapper, "SECRETVALUE") {
		t.Fatalf("imported spec persisted the raw credential: %s", wrapper)
	}
	if !strings.Contains(wrapper, "/admin") {
		t.Fatalf("imported spec lost the parsed candidates: %s", wrapper)
	}

	// an unknown format is a 400, not a silent no-op
	resp, _ = doJSON(t, "POST", api.URL+"/api/workspaces/"+id+"/import",
		map[string]string{"format": "burp", "content": "{}"})
	if resp.StatusCode != 400 {
		t.Fatalf("unknown format must 400, got %d", resp.StatusCode)
	}
}

func TestRepeaterTemplateLifecycle(t *testing.T) {
	api, _ := wsTestServer(t)

	resp, out := doJSON(t, "POST", api.URL+"/api/workspaces", map[string]string{"name": "Capture"})
	if resp.StatusCode != 201 {
		t.Fatalf("create workspace: %d", resp.StatusCode)
	}
	wsID, _ := out["id"].(string)

	resp, out = doJSON(t, "POST", api.URL+"/api/repeater/templates", map[string]any{
		"workspace_id": wsID, "name": "order lookup", "method": "get",
		"url": "https://acme.test/orders?id=7", "headers": map[string]string{"Accept": "application/json"},
	})
	if resp.StatusCode != 201 {
		t.Fatalf("save template: %d %v", resp.StatusCode, out)
	}
	if out["id"] == nil || out["method"] != "GET" {
		t.Fatalf("saved template shape wrong: %v", out)
	}

	// list returns the saved shape (array body)
	req, _ := http.NewRequest("GET", api.URL+"/api/workspaces/"+wsID+"/templates", nil)
	rr, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer rr.Body.Close()
	var list []map[string]any
	if err := json.NewDecoder(rr.Body).Decode(&list); err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0]["url"] != "https://acme.test/orders?id=7" {
		t.Fatalf("template list = %v", list)
	}

	// an empty URL is rejected
	resp, _ = doJSON(t, "POST", api.URL+"/api/repeater/templates", map[string]any{
		"workspace_id": wsID, "name": "bad", "method": "GET", "url": " ",
	})
	if resp.StatusCode != 400 {
		t.Fatalf("empty URL must 400, got %d", resp.StatusCode)
	}
}
