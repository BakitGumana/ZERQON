package web

// The AI report-narrative endpoints: feature-gated like every advisory
// pass, generated over the scan's case file, stored in the scan metadata,
// and readable back. The downloads then carry it (docx included) without
// regenerating.

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/IloveSinigang666/zerqon/internal/storage"
)

func TestScanNarrativeEndpoints(t *testing.T) {
	model := fakeOllama(t, `{
	  "executive_summary": "The login flow concentrates a verified XSS and a suspected SQLi.",
	  "key_observations": [{"title": "One flow, two injection classes", "detail": "Both payloads echo."}],
	  "recommended_actions": ["Retest the login flow with a session cookie"],
	  "risk_story": "Chained, session theft becomes data access."
	}`)
	defer model.Close()
	t.Setenv("ZERQON_LLM_CONFIG", filepath.Join(t.TempDir(), "llm.json"))

	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "narrative.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	scanID := seedAnalysisScan(t, st)

	srv := New(st, "")
	api := httptest.NewServer(srv.Handler())
	defer api.Close()

	// feature off: honest 409
	resp, err := http.Post(api.URL+"/api/scans/"+scanID+"/report/narrative", "application/json", bytes.NewReader([]byte("{}")))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("narrative feature off should 409, got %d", resp.StatusCode)
	}

	// enable the report pass via PUT /api/llm
	if err := putLLMConfigForTest(api.URL, model.URL, map[string]bool{"triage": false, "scraper": false, "report": true, "plan": false, "embeddings": false}); err != nil {
		t.Fatal(err)
	}

	resp, err = http.Post(api.URL+"/api/scans/"+scanID+"/report/narrative", "application/json", bytes.NewReader([]byte("{}")))
	if err != nil {
		t.Fatal(err)
	}
	var generated struct {
		Model            string   `json:"model"`
		ExecutiveSummary string   `json:"executive_summary"`
		Actions          []string `json:"recommended_actions"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&generated)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("narrative should 200, got %d", resp.StatusCode)
	}
	if generated.ExecutiveSummary == "" || len(generated.Actions) != 1 {
		t.Fatalf("unexpected narrative: %+v", generated)
	}

	// GET returns the stored narrative
	r, err := http.Get(api.URL + "/api/scans/" + scanID + "/report/narrative")
	if err != nil {
		t.Fatal(err)
	}
	var stored struct {
		Narrative *struct {
			ExecutiveSummary string `json:"executive_summary"`
		} `json:"narrative"`
	}
	_ = json.NewDecoder(r.Body).Decode(&stored)
	r.Body.Close()
	if stored.Narrative == nil || stored.Narrative.ExecutiveSummary != generated.ExecutiveSummary {
		t.Fatalf("stored narrative mismatch: %+v", stored)
	}

	// The docx download now carries it (labelled, no regeneration). The
	// docx is a zip: read the part, not the raw bytes.
	dl, err := http.Get(api.URL + "/api/scans/" + scanID + "/report?format=docx")
	if err != nil {
		t.Fatal(err)
	}
	defer dl.Body.Close()
	raw, _ := io.ReadAll(dl.Body)
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		t.Fatalf("docx download is not a zip: %v", err)
	}
	var doc string
	for _, f := range zr.File {
		if f.Name == "word/document.xml" {
			rc, _ := f.Open()
			b, _ := io.ReadAll(rc)
			_ = rc.Close()
			doc = string(b)
		}
	}
	if !strings.Contains(doc, "AI-GENERATED") {
		t.Fatal("docx download lost the narrative label")
	}

	// DELETE clears it
	del, err := http.NewRequest(http.MethodDelete, api.URL+"/api/scans/"+scanID+"/report/narrative", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := http.DefaultClient.Do(del); err != nil {
		t.Fatal(err)
	}
	r2, _ := http.Get(api.URL + "/api/scans/" + scanID + "/report/narrative")
	var cleared struct {
		Narrative *map[string]any `json:"narrative"`
	}
	_ = json.NewDecoder(r2.Body).Decode(&cleared)
	r2.Body.Close()
	if cleared.Narrative != nil {
		t.Fatalf("narrative survived delete: %+v", cleared.Narrative)
	}
}
