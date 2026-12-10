package tools

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNotesAppendRead(t *testing.T) {
	dir := t.TempDir()
	env := &Env{TaskDir: dir}
	n := &Notes{}

	if _, err := n.Run(context.Background(), env, json.RawMessage(`{"action":"append","text":"admin panel uses JWT HS256"}`)); err != nil {
		t.Fatalf("append: %v", err)
	}
	res, err := n.Run(context.Background(), env, json.RawMessage(`{"action":"read"}`))
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if !strings.Contains(string(res.Output), "JWT HS256") {
		t.Fatalf("note lost: %s", res.Output)
	}
	// Appends persist across tool instances (the file is the memory).
	if _, err := n.Run(context.Background(), env, json.RawMessage(`{"action":"append","text":"second"}`)); err != nil {
		t.Fatal(err)
	}
	res, _ = n.Run(context.Background(), env, json.RawMessage(`{"action":"read"}`))
	if strings.Count(string(res.Output), "- ") != 2 {
		t.Fatalf("expected 2 notes: %s", res.Output)
	}
}

func TestNotesNeedsTaskDir(t *testing.T) {
	if _, err := (&Notes{}).Run(context.Background(), &Env{}, json.RawMessage(`{"action":"append","text":"x"}`)); err == nil {
		t.Fatal("no task dir must fail honestly")
	}
}

func TestTodoAddListDone(t *testing.T) {
	env := &Env{TaskDir: t.TempDir()}
	td := &Todo{}

	if _, err := td.Run(context.Background(), env, json.RawMessage(`{"action":"add","item":"probe /admin with role B"}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := td.Run(context.Background(), env, json.RawMessage(`{"action":"add","item":"test upload extension filter"}`)); err != nil {
		t.Fatal(err)
	}
	res, err := td.Run(context.Background(), env, json.RawMessage(`{"action":"list"}`))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(res.Output), "[ ] 1.") || !strings.Contains(string(res.Output), "[ ] 2.") {
		t.Fatalf("list: %s", res.Output)
	}
	if _, err := td.Run(context.Background(), env, json.RawMessage(`{"action":"done","id":1}`)); err != nil {
		t.Fatal(err)
	}
	res, _ = td.Run(context.Background(), env, json.RawMessage(`{"action":"list"}`))
	if !strings.Contains(string(res.Output), "[x] 1.") {
		t.Fatalf("done not rendered: %s", res.Output)
	}
	// The ledger persists to disk as JSON the operator can read.
	data, err := os.ReadFile(filepath.Join(env.TaskDir, "todo.json"))
	if err != nil || !strings.Contains(string(data), "upload extension") {
		t.Fatalf("persistence: %v", err)
	}
	if _, err := td.Run(context.Background(), env, json.RawMessage(`{"action":"done","id":99}`)); err == nil {
		t.Fatal("unknown id must fail")
	}
}

func TestThreatModelSetRead(t *testing.T) {
	env := &Env{TaskDir: t.TempDir()}
	tm := &ThreatModel{}

	if res, err := tm.Run(context.Background(), env, json.RawMessage(`{"action":"read"}`)); err != nil || string(res.Output) != "(empty)" {
		t.Fatalf("empty read: %v %s", err, res.Output)
	}
	if _, err := tm.Run(context.Background(), env, json.RawMessage(`{"action":"set","model":"# assets\n- /api (session cookie)"}`)); err != nil {
		t.Fatal(err)
	}
	res, err := tm.Run(context.Background(), env, json.RawMessage(`{"action":"read"}`))
	if err != nil || !strings.Contains(string(res.Output), "/api (session cookie)") {
		t.Fatalf("read: %v %s", err, res.Output)
	}
}

func TestCoverageMarkReport(t *testing.T) {
	env := &Env{TaskDir: t.TempDir()}
	c := &Coverage{}

	if _, err := c.Run(context.Background(), env, json.RawMessage(`{"action":"mark","area":"admin panel","status":"tested"}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Run(context.Background(), env, json.RawMessage(`{"action":"mark","area":"file upload","status":"missed"}`)); err != nil {
		t.Fatal(err)
	}
	// Re-marking the same area updates instead of duplicating.
	if _, err := c.Run(context.Background(), env, json.RawMessage(`{"action":"mark","area":"admin panel","status":"tested"}`)); err != nil {
		t.Fatal(err)
	}
	res, err := c.Run(context.Background(), env, json.RawMessage(`{"action":"report"}`))
	if err != nil {
		t.Fatal(err)
	}
	out := string(res.Output)
	// Missed renders first (the honest part), and there is exactly one row
	// per area.
	if strings.Index(out, "file upload") > strings.Index(out, "admin panel") {
		t.Fatalf("missed must render first: %s", out)
	}
	if strings.Count(out, "admin panel") != 1 {
		t.Fatalf("duplicate rows: %s", out)
	}
	if _, err := c.Run(context.Background(), env, json.RawMessage(`{"action":"mark","area":"x","status":"won"}`)); err == nil {
		t.Fatal("bad status must fail")
	}
}

func TestScratchpadsAreRiskRead(t *testing.T) {
	// The write gate in the exploiter loop refuses RiskWrite tools in
	// read-only runs. Scratchpads MUST NOT be refused there — they never
	// touch the target. If someone "fixes" the grade to RiskWrite, long
	// read-only runs lose their memory; this test pins the semantics.
	for _, tool := range []Tool{&Notes{}, &Todo{}, &ThreatModel{}, &Coverage{}} {
		if tool.Risk() != RiskRead {
			t.Fatalf("%s must be RiskRead (task-dir only, never target-facing)", tool.Name())
		}
	}
}
