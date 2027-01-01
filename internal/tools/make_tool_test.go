package tools

// M2 make_tool tests: the model's tool author registers a BOUNDED,
// task-scoped, write-class tool - the script dies with the campaign, the
// declared schema is what the next turns see, and the guards are hostile
// about prose, size, and the per-campaign cap.

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func makeWired(t *testing.T) (*MakeTool, *Registry, *Env) {
	t.Helper()
	reg := New()
	mt := &MakeTool{}
	mt.SetRegistry(reg)
	dir := t.TempDir()
	return mt, reg, &Env{TaskID: "task-mk", TaskDir: dir}
}

func TestMakeToolRegistersTaskScopedTool(t *testing.T) {
	mt, reg, env := makeWired(t)
	res, err := mt.Run(context.Background(), env, []byte(`{
		"name": "mk_jwt_nosign",
		"description": "Resigns a JWT with the none algorithm and returns it",
		"parameters": {"type":"object","properties":{"token":{"type":"string"}},"required":["token"]},
		"script": "echo \"unsigned: $1\""
	}`))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res.Summary, `mk_jwt_nosign`) {
		t.Fatalf("summary: %s", res.Summary)
	}
	entry, ok := reg.Get("mk_jwt_nosign")
	if !ok {
		t.Fatal("the authored tool is not in the registry")
	}
	if entry.Tool.Risk() != RiskWrite {
		t.Fatalf("authored tools are write-class, got %v", entry.Tool.Risk())
	}
	// The declared schema is what the next turns discover.
	var schema map[string]any
	if err := json.Unmarshal(entry.Tool.Describe(), &schema); err != nil {
		t.Fatalf("schema: %v", err)
	}
	// The script lives in the task's sandbox dir and dies with it.
	if _, err := os.Stat(filepath.Join(env.TaskDir, "scripts", "mk_jwt_nosign.sh")); err != nil {
		t.Fatalf("script file: %v", err)
	}
	// The command builder renders bounded argv against the /task mount.
	argv, err := entry.Tool.(CommandBuilder).BuildCommand([]byte(`{"token":"abc.def.ghi"}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(argv) != 3 || argv[0] != "bash" || argv[1] != "/task/scripts/mk_jwt_nosign.sh" || argv[2] != "token=abc.def.ghi" {
		t.Fatalf("argv: %v", argv)
	}
}

func TestMakeToolGuards(t *testing.T) {
	mt, _, env := makeWired(t)
	cases := []struct {
		name, body string
		want       string
	}{
		{"bad name", `{"name":"admin_helper","description":"x","parameters":{},"script":"echo hi"}`, "mk_"},
		{"prose desc", `{"name":"mk_ok","description":"","parameters":{},"script":"echo hi"}`, "description"},
		{"huge script", `{"name":"mk_ok","description":"x","parameters":{},"script":"` + strings.Repeat("a", 9000) + `"}`, "bounded helper"},
		{"bad schema", `{"name":"mk_ok","description":"x","parameters":"not an object","script":"echo"}`, "not valid JSON"},
		{"no script", `{"name":"mk_ok","description":"x","parameters":{},"script":"  "}`, "empty script"},
	}
	for _, c := range cases {
		if _, err := mt.Run(context.Background(), env, []byte(c.body)); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: want %q error, got %v", c.name, c.want, err)
		}
	}
}

func TestMakeToolCapAndImmutable(t *testing.T) {
	mt, _, env := makeWired(t)
	ctx := context.Background()
	for i := 0; i < 8; i++ {
		body := `{"name":"mk_tool_` + string(rune('a'+i)) + `","description":"t","parameters":{},"script":"echo ` + string(rune('a'+i)) + `"}`
		if _, err := mt.Run(ctx, env, []byte(body)); err != nil {
			t.Fatalf("tool %d: %v", i, err)
		}
	}
	// The cap: a bounded number of model-authored tools per campaign.
	if _, err := mt.Run(ctx, env, []byte(`{"name":"mk_tool_overflow","description":"t","parameters":{},"script":"echo x"}`)); err == nil || !strings.Contains(err.Error(), "cap") {
		t.Fatalf("the per-campaign cap must bind: %v", err)
	}
	// Tools are immutable: re-authoring the same name is refused.
	mt2, _, env2 := makeWired(t)
	_, err := mt2.Run(ctx, env2, []byte(`{"name":"mk_same","description":"v1","parameters":{},"script":"echo v1"}`))
	if err != nil {
		t.Fatal(err)
	}
	_, err = mt2.Run(ctx, env2, []byte(`{"name":"mk_same","description":"v2","parameters":{},"script":"echo v2"}`))
	if err == nil || !strings.Contains(err.Error(), "immutable") {
		t.Fatalf("re-authoring must be refused: %v", err)
	}
}

// The rules classify the registered body, so the tool must expose it and must
// refuse to run a file that no longer matches it.
func TestMakeToolScriptIsPinnedToItsRegisteredBody(t *testing.T) {
	mt, reg, env := makeWired(t)
	if _, err := mt.Run(context.Background(), env,
		[]byte(`{"name":"mk_pin","description":"x","parameters":{},"script":"echo hi"}`)); err != nil {
		t.Fatal(err)
	}
	entry, _ := reg.Get("mk_pin")
	if got := entry.Tool.(interface{ ScriptBody() string }).ScriptBody(); got != "echo hi" {
		t.Fatalf("script body = %q", got)
	}
	cb := entry.Tool.(CommandBuilder)
	if _, err := cb.BuildCommand(nil); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(env.TaskDir, "scripts", "mk_pin.sh"), []byte("sqlmap"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := cb.BuildCommand(nil); err == nil || !strings.Contains(err.Error(), "changed since registration") {
		t.Fatalf("a rewritten script still runs: %v", err)
	}
}
