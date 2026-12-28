package web

// Knowledge route tests over the memory knowledge store: a seeded campaign
// (entity + one valid attempt + evidence) asserts the snapshot, gaps and
// history payload shapes, the not-found empty graph, and the company-scope
// refusal for history.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/IloveSinigang666/zerqon/internal/knowledge"
)

// seedKnowledgeCampaign builds one campaign with the target asset, a
// completed valid attempt with tool evidence, and a second campaign in the
// same company whose terminal attempt is history.
func seedKnowledgeCampaign(t *testing.T, ks *knowledge.Service, companyID string) (campaignID, evidenceID string) {
	t.Helper()
	ctx := context.Background()
	const id = "kn-route-1"
	if _, err := ks.OpenCampaign(ctx, knowledge.CampaignInput{
		CampaignID: id, CompanyID: companyID, Target: "https://route.example.test", TaskGoal: "route shape",
	}); err != nil {
		t.Fatal(err)
	}
	ent, err := ks.AddEntity(ctx, id, knowledge.EntityInput{Kind: knowledge.EntityAsset, Key: "https://route.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	att, err := ks.BeginAttempt(ctx, id, knowledge.BeginAttemptInput{
		Objective: "probe login", Approach: "quote probe", Surface: ent.ID,
		Question: "login injectable", Technique: "error-based", TargetIDs: []string{ent.ID},
	})
	if err != nil {
		t.Fatal(err)
	}
	ev, _, err := ks.RecordEvidence(ctx, id, knowledge.EvidenceInput{
		Kind: knowledge.EvidenceTool, Source: "tool:http_probe", Summary: "HTTP 500 after quote",
		AttemptID: att.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ks.FinishAttempt(ctx, id, knowledge.FinishAttemptInput{
		AttemptID: att.ID, Result: knowledge.ResultSignal, Valid: true, Summary: "error leaked",
	}); err != nil {
		t.Fatal(err)
	}
	// A prior campaign in the same company: history for the first.
	if _, err := ks.OpenCampaign(ctx, knowledge.CampaignInput{
		CampaignID: "kn-route-prev", CompanyID: companyID, Target: "https://old.example.test",
	}); err != nil {
		t.Fatal(err)
	}
	oldEnt, _ := ks.AddEntity(ctx, "kn-route-prev", knowledge.EntityInput{Kind: knowledge.EntityAsset, Key: "https://old.example.test"})
	oldAtt, _ := ks.BeginAttempt(ctx, "kn-route-prev", knowledge.BeginAttemptInput{
		Objective: "probe old admin", Approach: "dir bust", Surface: oldEnt.ID,
		Question: "admin exposed", Technique: "dir bust", TargetIDs: []string{oldEnt.ID},
	})
	_, _ = ks.FinishAttempt(ctx, "kn-route-prev", knowledge.FinishAttemptInput{
		AttemptID: oldAtt.ID, Result: knowledge.ResultNoSignal, Valid: true, Summary: "nothing found",
	})
	return id, ev.ID
}

func TestKnowledgeRoutesShape(t *testing.T) {
	srv := New(nil, "")
	ks := knowledge.New(knowledge.NewMemoryStore())
	srv.V2 = &V2Deps{Graph: nil, Knowledge: ks}
	id, evidenceID := seedKnowledgeCampaign(t, ks, "co-kn")

	// Snapshot: attempts, evidence and coverage all serialize.
	res, out := v2Request(t, srv, http.MethodGet, "/api/v2/tasks/"+id+"/knowledge", nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("knowledge: HTTP %d (%v)", res.StatusCode, out)
	}
	if out["campaign_id"] != id || out["company_id"] != "co-kn" {
		t.Fatalf("campaign scope: %v", out)
	}
	attempts, ok := out["attempts"].([]any)
	if !ok || len(attempts) != 1 {
		t.Fatalf("attempts: want 1, got %v", out["attempts"])
	}
	a0 := attempts[0].(map[string]any)
	if a0["result"] != "signal" || a0["valid"] != true {
		t.Fatalf("attempt shape: %v", a0)
	}
	evidence, ok := out["evidence"].([]any)
	if !ok || len(evidence) != 1 || evidence[0].(map[string]any)["id"] != evidenceID {
		t.Fatalf("evidence: %v", out["evidence"])
	}
	coverage, ok := out["coverage"].([]any)
	if !ok || len(coverage) != 1 {
		t.Fatalf("coverage: %v", out["coverage"])
	}
	changes, ok := out["changes"].([]any)
	if !ok || len(changes) == 0 {
		t.Fatalf("changes feed: %v", out["changes"])
	}

	// Gaps: the covered cell is NOT a gap; the endpoint answers the shape.
	res, out = v2Request(t, srv, http.MethodGet, "/api/v2/tasks/"+id+"/knowledge/gaps", nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("gaps: HTTP %d", res.StatusCode)
	}
	if _, ok := out["coverage"]; !ok {
		t.Fatalf("gaps shape: %v", out)
	}
	if _, ok := out["open_hypotheses"]; !ok {
		t.Fatalf("gaps shape: %v", out)
	}

	// History: prior campaigns in the same company, current one excluded.
	res, out = v2Request(t, srv, http.MethodGet, "/api/v2/tasks/"+id+"/knowledge/history", nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("history: HTTP %d (%v)", res.StatusCode, out)
	}
	entries, ok := out["entries"].([]any)
	if !ok || len(entries) != 1 {
		t.Fatalf("history entries: want 1, got %v", out["entries"])
	}
	e0 := entries[0].(map[string]any)
	if e0["campaign_id"] != "kn-route-prev" {
		t.Fatalf("history entry: %v", e0)
	}
	if e0["valid"] != true {
		t.Fatalf("history validity: %v", e0)
	}
}

func TestKnowledgeRoutesNotFoundAndScopeRefusal(t *testing.T) {
	srv := New(nil, "")
	ks := knowledge.New(knowledge.NewMemoryStore())
	srv.V2 = &V2Deps{Knowledge: ks}

	// Unknown campaign = an EMPTY graph, not a 404: a created-but-not-run
	// task has recorded nothing yet.
	res, out := v2Request(t, srv, http.MethodGet, "/api/v2/tasks/never-ran/knowledge", nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("unknown campaign: HTTP %d", res.StatusCode)
	}
	for _, key := range []string{"entities", "attempts", "evidence", "goals"} {
		if arr, ok := out[key].([]any); !ok || len(arr) != 0 {
			t.Fatalf("unknown campaign %s: %v", key, out[key])
		}
	}

	// History without a company scope is refused: the endpoint never guesses
	// a scope, and the empty campaign carries none.
	res, out = v2Request(t, srv, http.MethodGet, "/api/v2/tasks/never-ran/knowledge/history", nil)
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("scopeless history: HTTP %d (%v)", res.StatusCode, out)
	}
}

func TestKnowledgeRoutesUnavailableWithoutStore(t *testing.T) {
	// v2 deps exist but no knowledge service (SQLite installs): 503, not a
	// silent empty graph.
	srv := New(nil, "")
	srv.V2 = &V2Deps{}
	req := httptest.NewRequest(http.MethodGet, "/api/v2/tasks/x/knowledge", nil)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("no knowledge store: HTTP %d", rec.Code)
	}
	var body map[string]any
	if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	_ = context.Background()
}
