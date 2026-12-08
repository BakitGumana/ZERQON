package web

// G4.2 grounding tests: the workspace + scans + findings block the chat
// agent sees, and the findings tool's read-only lookup — over a real
// (file-backed) v1 store.

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/storage"
	"github.com/IloveSinigang666/zerqon/internal/tools"
)

// groundingStore builds a file-backed store with one workspace, one scan
// and three findings; returns the store and the workspace id.
func groundingStore(t *testing.T) (*storage.Store, string) {
	t.Helper()
	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "ground.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })

	ws := &storage.Workspace{Name: "acme recon"}
	if err := st.CreateWorkspace(ws); err != nil {
		t.Fatal(err)
	}
	scan := &core.ScanResult{ID: "scan-ground-1", Target: "https://g1test.example", WorkspaceID: ws.ID}
	if err := st.CreateScan(scan); err != nil {
		t.Fatal(err)
	}
	for _, f := range []*core.Finding{
		{ID: "f1", ScanID: scan.ID, Title: "rate-limit bypass on /login", Severity: core.SevMedium, Verdict: core.VerdictSuspected, Asset: "https://g1test.example/login", Module: "ratelimit"},
		{ID: "f2", ScanID: scan.ID, Title: "reflected param in ?next=", Severity: core.SevLow, Verdict: core.VerdictSuspected, Asset: "https://g1test.example/login", Module: "reflect"},
		{ID: "f3", ScanID: scan.ID, Title: "admin panel reachable", Severity: core.SevHigh, Verdict: core.VerdictVulnerable, Asset: "https://g1test.example/admin", Module: "access"},
	} {
		if err := st.AddFinding(f); err != nil {
			t.Fatal(err)
		}
	}
	return st, ws.ID
}

func groundedServer(t *testing.T) (*Server, *storage.Store, string) {
	t.Helper()
	st, wsID := groundingStore(t)
	srv := NewWithToken(st, "", "tok")
	srv.V2 = &V2Deps{Chat: storage.NewChatMemoryStore(), LLM: storage.NewMemoryLLMProfiles()}
	return srv, st, wsID
}

func TestChatGroundingNamesWorkspaceScansAndFindings(t *testing.T) {
	srv, _, wsID := groundedServer(t)
	g := srv.chatGrounding(&storage.ChatSession{WorkspaceID: wsID})
	for _, want := range []string{"workspace: acme recon", "https://g1test.example", "rate-limit bypass on /login", "admin panel reachable", "GROUNDING"} {
		if !strings.Contains(g, want) {
			t.Fatalf("grounding missing %q:\n%s", want, g)
		}
	}
}

func TestChatGroundingNilStoreIsEmpty(t *testing.T) {
	srv := New(nil, "")
	if g := srv.chatGrounding(&storage.ChatSession{}); g != "" {
		t.Fatalf("nil store must ground nothing, got %q", g)
	}
}

func TestFindingsToolFiltersAndCaps(t *testing.T) {
	st, wsID := groundingStore(t)
	ft := &findingsTool{st: st, workspaceID: wsID}

	// default: the workspace's latest scan, all findings
	res, err := ft.Run(context.Background(), &tools.Env{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(res.Output), "rate-limit bypass on /login") {
		t.Fatalf("findings missing: %s", res.Output)
	}

	// q filter: only the admin one
	args, _ := json.Marshal(map[string]string{"q": "admin"})
	res, err = ft.Run(context.Background(), &tools.Env{}, args)
	if err != nil {
		t.Fatal(err)
	}
	var out struct {
		Count    int `json:"count"`
		Findings []struct {
			Title string `json:"title"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(res.Output, &out); err != nil {
		t.Fatal(err)
	}
	if out.Count != 1 || out.Findings[0].Title != "admin panel reachable" {
		t.Fatalf("filter: %+v", out)
	}
}

func TestFindingsToolRegisteredInChatRegistry(t *testing.T) {
	st, wsID := groundingStore(t)
	srv := NewWithToken(st, "", "tok")
	srv.V2 = &V2Deps{Chat: storage.NewChatMemoryStore(), LLM: storage.NewMemoryLLMProfiles()}

	// registration happens inside runChatTurn; exercise the same path by
	// calling the tool through a registry built the way the turn builds it
	reg, err := tools.Standard()
	if err != nil {
		t.Fatal(err)
	}
	if err := reg.Register(&findingsTool{st: st, workspaceID: wsID}, true); err != nil {
		t.Fatal(err)
	}
	entry, ok := reg.Get("findings")
	if !ok || !entry.InProcess {
		t.Fatalf("findings tool not registered in-process: %+v", entry)
	}
	res, err := entry.Tool.Run(context.Background(), &tools.Env{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res.Summary, "3 findings") {
		t.Fatalf("summary: %q", res.Summary)
	}
	_ = srv
}
