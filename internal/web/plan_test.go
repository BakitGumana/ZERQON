package web

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/storage"
)

func TestScanPlanEndpoints(t *testing.T) {
	model := fakeOllama(t, `{"summary":"Confirm the suspected SQLi first.","steps":[
	  {"title":"Confirm SQLi with boolean pairs","why":"500s appear only on payload requests","how":"id=1 AND 1=1 vs id=1 AND 1=2","focus":"/item","priority":5},
	  {"title":"Check the /admin page auth","why":"admin page was reachable","how":"request it without a session","focus":"https://shop.lab.local/admin","priority":2}]}`)
	defer model.Close()
	t.Setenv("ZERQON_LLM_CONFIG", filepath.Join(t.TempDir(), "llm.json"))

	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "plan.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	scanID := seedAnalysisScan(t, st)

	srv := New(st, "")
	api := httptest.NewServer(srv.Handler())
	defer api.Close()

	// feature off: honest 409
	resp, err := http.Post(api.URL+"/api/scans/"+scanID+"/plan", "application/json", bytes.NewReader([]byte("{}")))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("plan feature off should 409, got %d", resp.StatusCode)
	}

	// enable the planner via PUT /api/llm
	if err := putLLMConfigForTest(api.URL, model.URL, map[string]bool{"triage": true, "scraper": false, "report": false, "plan": true, "embeddings": false}); err != nil {
		t.Fatal(err)
	}

	resp, err = http.Post(api.URL+"/api/scans/"+scanID+"/plan", "application/json", bytes.NewReader([]byte("{}")))
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("plan should 200, got %d", resp.StatusCode)
	}
	var generated struct {
		Model   string `json:"model"`
		Summary string `json:"summary"`
		Steps   []struct {
			Title    string `json:"title"`
			Priority int    `json:"priority"`
		} `json:"steps"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&generated)
	resp.Body.Close()
	if generated.Model != "test-model" || generated.Summary == "" || len(generated.Steps) != 2 {
		t.Fatalf("unexpected plan: %+v", generated)
	}

	// GET returns the stored plan
	r, err := http.Get(api.URL + "/api/scans/" + scanID + "/plan")
	if err != nil {
		t.Fatal(err)
	}
	var stored struct {
		Plan *struct {
			Summary string `json:"summary"`
		} `json:"plan"`
	}
	_ = json.NewDecoder(r.Body).Decode(&stored)
	r.Body.Close()
	if stored.Plan == nil || stored.Plan.Summary != "Confirm the suspected SQLi first." {
		t.Fatalf("stored plan missing: %+v", stored.Plan)
	}

	// DELETE clears it; the finding survives untouched
	del, err := doDelete(api.URL + "/api/scans/" + scanID + "/plan")
	if err != nil {
		t.Fatal(err)
	}
	del.Body.Close()
	if del.StatusCode != http.StatusOK {
		t.Fatalf("clear should 200, got %d", del.StatusCode)
	}
	fs, err := st.ListFindings(scanID)
	if err != nil || len(fs) != 1 {
		t.Fatalf("finding must survive: %v %v", fs, err)
	}
	if p, _ := st.GetScanPlan(scanID); p != nil {
		t.Fatalf("plan should be gone: %+v", p)
	}
}

func TestGetScanPlanEmpty(t *testing.T) {
	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "plan.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	scanID := seedAnalysisScan(t, st)

	srv := New(st, "")
	api := httptest.NewServer(srv.Handler())
	defer api.Close()

	r, err := http.Get(api.URL + "/api/scans/" + scanID + "/plan")
	if err != nil {
		t.Fatal(err)
	}
	var parsed struct {
		Plan *map[string]any `json:"plan"`
	}
	_ = json.NewDecoder(r.Body).Decode(&parsed)
	r.Body.Close()
	if parsed.Plan != nil {
		t.Fatalf("no plan yet must return null: %v", parsed.Plan)
	}
}

func TestPlanStorageRoundTrip(t *testing.T) {
	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "plan.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	scanID := seedAnalysisScan(t, st)

	plan := &core.NextStepPlan{
		ScanID: scanID, Model: "m", PromptVer: core.PlanPromptVersion,
		Summary: "s", CreatedAt: time.Now(),
		Steps: []core.PlanStep{{Title: "t", Why: "w", How: "h", Focus: "f", Priority: 3}},
	}
	if err := st.PutScanPlan(scanID, plan); err != nil {
		t.Fatalf("put: %v", err)
	}
	got, err := st.GetScanPlan(scanID)
	if err != nil || got == nil {
		t.Fatalf("get: %v %v", got, err)
	}
	if got.Model != "m" || len(got.Steps) != 1 || got.Steps[0].Priority != 3 {
		t.Fatalf("round trip lost fields: %+v", got)
	}
	if err := st.DeleteScanPlan(scanID); err != nil {
		t.Fatal(err)
	}
	if p, _ := st.GetScanPlan(scanID); p != nil {
		t.Fatal("delete failed")
	}
}
