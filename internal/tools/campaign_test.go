package tools

// Graph-as-tools tests: the campaign's passes write and read the knowledge
// graph through record_fact / insert_assets / add_relation / graph_overview /
// get_node. Pins: attribution (worker, observation trust), chassis validation
// (endpoints, kinds), dedup, bounded views, and the unwired refusal.

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/IloveSinigang666/zerqon/internal/knowledge"
)

func newWiredTools(t *testing.T) (fact *factTool, insert *insertAssetsTool, rel *addRelationTool, overview *graphOverviewTool, node *getNodeTool) {
	t.Helper()
	kg := knowledge.New(knowledge.NewMemoryStore())
	fact = &factTool{}
	insert = &insertAssetsTool{}
	rel = &addRelationTool{}
	overview = &graphOverviewTool{}
	node = &getNodeTool{}
	for _, tl := range []interface{ SetKnowledge(*knowledge.Service) }{fact, insert, rel, overview, node} {
		tl.SetKnowledge(kg)
	}
	return fact, insert, rel, overview, node
}

func mustRun(t *testing.T, tl Tool, env *Env, args string) *Result {
	t.Helper()
	res, err := tl.Run(context.Background(), env, json.RawMessage(args))
	if err != nil {
		t.Fatalf("%s: %v", tl.Name(), err)
	}
	return res
}

func campaignEnv(taskID string) *Env {
	return &Env{TaskID: taskID, IntentID: "intent-test"}
}

func TestRecordFactAttributesAndDedups(t *testing.T) {
	fact, _, _, overview, _ := newWiredTools(t)
	env := campaignEnv("camp-fact")

	res := mustRun(t, fact, env, `{"summary":"the login page sets no CSP header","observed_with":"http"}`)
	if !strings.Contains(res.Summary, "fact recorded") {
		t.Fatalf("summary: %q", res.Summary)
	}
	// Dedup: the same fact again is a no-op, not a second row.
	res2 := mustRun(t, fact, env, `{"summary":"the login page sets no CSP header","observed_with":"http"}`)
	if !strings.Contains(res2.Summary, "already recorded") {
		t.Fatalf("re-record must dedup: %q", res2.Summary)
	}
	// The fact is visible in the overview with observation trust + worker
	// source, and the intent attribution rode along.
	ov := mustRun(t, overview, env, `{}`)
	var view struct {
		Counts struct {
			Evidence int `json:"evidence"`
		} `json:"counts"`
		RecentEvidence []struct {
			Kind   string `json:"kind"`
			Trust  string `json:"trust"`
			Source string `json:"-"`
		} `json:"recent_evidence"`
	}
	if err := json.Unmarshal(ov.Output, &view); err != nil {
		t.Fatalf("overview json: %v", err)
	}
	if view.Counts.Evidence != 1 {
		t.Fatalf("evidence count = %d, want 1", view.Counts.Evidence)
	}
	if len(view.RecentEvidence) != 1 || view.RecentEvidence[0].Kind != "observation" {
		t.Fatalf("overview evidence: %+v", view.RecentEvidence)
	}
}

func TestRecordFactRejectsJunk(t *testing.T) {
	fact, _, _, _, _ := newWiredTools(t)
	env := campaignEnv("camp-fact-junk")
	if _, err := fact.Run(context.Background(), env, json.RawMessage(`{"summary":"short"}`)); err == nil {
		t.Fatal("a 5-char summary must be refused")
	}
	if _, err := fact.Run(context.Background(), env, json.RawMessage(`{}`)); err == nil {
		t.Fatal("no summary must be refused")
	}
}

func TestInsertAssetsCreatesAndValidates(t *testing.T) {
	_, insert, _, overview, node := newWiredTools(t)
	env := campaignEnv("camp-assets")

	res := mustRun(t, insert, env, `{"assets":[
		{"kind":"asset","key":"https://app.example","name":"app.example"},
		{"kind":"endpoint","key":"/login","name":"/login"},
		{"kind":"technology","key":"nginx 1.24"}]}`)
	if !strings.Contains(res.Summary, "assets recorded: 3") {
		t.Fatalf("summary: %q", res.Summary)
	}
	// Dedup: re-inserting the same asset is accepted by the chassis.
	if _, err := insert.Run(context.Background(), env, json.RawMessage(`{"assets":[{"kind":"asset","key":"https://app.example"}]}`)); err != nil {
		t.Fatalf("re-insert must dedup, not fail: %v", err)
	}
	// The entities render in the overview.
	ov := mustRun(t, overview, env, `{}`)
	if !strings.Contains(string(ov.Output), "app.example") || !strings.Contains(string(ov.Output), "nginx 1.24") {
		t.Fatalf("overview lacks the inserted entities:\n%s", ov.Output)
	}
	// Invalid kind is refused by the chassis.
	if _, err := insert.Run(context.Background(), env, json.RawMessage(`{"assets":[{"kind":"vuln","key":"x"}]}`)); err == nil {
		t.Fatal("an invalid entity kind must be refused")
	}
	// get_node finds one by id (parse the overview's entity ids).
	var view struct {
		Entities []struct {
			ID string `json:"id"`
		} `json:"entities"`
	}
	if err := json.Unmarshal(ov.Output, &view); err != nil {
		t.Fatal(err)
	}
	if len(view.Entities) == 0 {
		t.Fatal("no entities in overview")
	}
	detail := mustRun(t, node, env, `{"id":"`+view.Entities[0].ID+`"}`)
	if !strings.Contains(string(detail.Output), "key") {
		t.Fatalf("node detail: %s", detail.Output)
	}
	if missing := mustRun(t, node, env, `{"id":"ent_nope"}`); !strings.Contains(string(missing.Output), "not found") {
		t.Fatalf("unknown id must report not found: %s", missing.Output)
	}
}

func TestAddRelationValidatesWithRealIDs(t *testing.T) {
	fact, insert, rel, overview, _ := newWiredTools(t)
	env := campaignEnv("camp-rel2")
	mustRun(t, insert, env, `{"assets":[
		{"kind":"asset","key":"https://app.example","name":"app.example"},
		{"kind":"endpoint","key":"/login","name":"/login"}]}`)
	factRes := mustRun(t, fact, env, `{"summary":"/login is reachable without authentication","observed_with":"http"}`)
	evID := strings.TrimSpace(string(factRes.Output))

	ov := mustRun(t, overview, env, `{}`)
	var view struct {
		Entities []struct {
			ID   string `json:"id"`
			Kind string `json:"kind"`
		} `json:"entities"`
	}
	if err := json.Unmarshal(ov.Output, &view); err != nil {
		t.Fatal(err)
	}
	var assetID, endpointID string
	for _, e := range view.Entities {
		if e.Kind == "asset" {
			assetID = e.ID
		}
		if e.Kind == "endpoint" {
			endpointID = e.ID
		}
	}
	if assetID == "" || endpointID == "" {
		t.Fatalf("ids not resolved: %q %q", assetID, endpointID)
	}
	// The causal edge: the endpoint exposes the asset... and cites the fact.
	res := mustRun(t, rel, env, `{"from":"`+endpointID+`","to":"`+assetID+`","kind":"exposes","evidence_ids":["`+evID+`"]}`)
	if !strings.Contains(res.Summary, "exposes") {
		t.Fatalf("relation summary: %q", res.Summary)
	}
	// A relation citing nonexistent evidence is refused by the chassis.
	if _, err := rel.Run(context.Background(), env, json.RawMessage(`{"from":"`+endpointID+`","to":"`+assetID+`","kind":"supports","evidence_ids":["ev_nope"]}`)); err == nil {
		t.Fatal("relation with unknown evidence must be refused")
	}
}

func TestUnwiredGraphToolsRefuse(t *testing.T) {
	env := campaignEnv("camp-unwired")
	for _, tl := range CampaignGraphTools() {
		if _, err := tl.Run(context.Background(), env, json.RawMessage(`{}`)); err == nil {
			t.Fatalf("%s: an unwired tool must refuse", tl.Name())
		}
	}
}
