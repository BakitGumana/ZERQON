package templates

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/IloveSinigang666/roastmywebsite/internal/core"
)

func write(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

const goodTemplate = `
id: exposed-admin-panel
name: Exposed admin panel
category: vuln
mode: safe
severity: medium
paths: [/admin, /administrator]
match:
  strategy: any
  status: 200
  body: ["admin login"]
description: reachable admin login
`

func TestLoadValidAndInvalid(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "good.yaml", goodTemplate)
	write(t, dir, "bad.yaml", "id: [broken")
	write(t, dir, "noid.yaml", "name: No ID\npaths: [/x]\nmatch:\n  body: [x]\n")
	write(t, dir, "notes.txt", "ignored: not yaml")

	loaded, errs := Load(dir)
	if len(loaded) != 1 {
		t.Fatalf("expected 1 loaded template, got %d (errs %v)", len(loaded), errs)
	}
	if len(errs) != 2 {
		t.Fatalf("expected 2 errors (bad yaml + missing id), got %d: %v", len(errs), errs)
	}
	if loaded[0].ID != "exposed-admin-panel" {
		t.Errorf("id=%q", loaded[0].ID)
	}
}

func TestLoadDuplicateIDIgnored(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "a.yaml", goodTemplate)
	write(t, dir, "b.yaml", goodTemplate)

	loaded, errs := Load(dir)
	if len(loaded) != 1 {
		t.Fatalf("duplicate id should be ignored: got %d", len(loaded))
	}
	if len(errs) != 1 {
		t.Fatalf("expected 1 duplicate error, got %d", len(errs))
	}
}

func TestEvaluateStrategies(t *testing.T) {
	tpl := &Template{
		Match: Match{Strategy: "any", Body: []string{"alpha", "beta"}},
	}
	if !tpl.Evaluate(&core.Probe{Status: 200, Body: "has ALPHA here"}) {
		t.Error("any + case-insensitive match should pass")
	}
	if tpl.Evaluate(&core.Probe{Status: 200, Body: "nothing relevant"}) {
		t.Error("no substring match should fail")
	}

	all := &Template{Match: Match{Strategy: "all", Body: []string{"alpha", "beta"}}}
	if !all.Evaluate(&core.Probe{Body: "alpha then beta"}) {
		t.Error("all with both substrings should pass")
	}
	if all.Evaluate(&core.Probe{Body: "only alpha"}) {
		t.Error("all with one substring should fail")
	}

	status := &Template{Match: Match{Status: 403}}
	if status.Evaluate(&core.Probe{Status: 200, Body: "x"}) {
		t.Error("status mismatch should fail")
	}
}

func TestDefaultsFillOptionalFields(t *testing.T) {
	tpl := &Template{ID: "x", Name: "X", Paths: []string{"admin", "/panel"}, Match: Match{Body: []string{"y"}}}
	tpl.Defaults()
	if tpl.Mode != "safe" || tpl.Severity != "medium" || tpl.Match.Strategy != "any" {
		t.Errorf("defaults not applied: %+v", tpl)
	}
	if tpl.Paths[0] != "/admin" || tpl.Paths[1] != "/panel" {
		t.Errorf("paths not slash-prefixed: %v", tpl.Paths)
	}
}

// stubClient satisfies core.HTTPDoer with a canned probe per URL.
type stubClient struct {
	probes map[string]*core.Probe
}

func (s *stubClient) Do(ctx context.Context, method, rawURL string, body []byte, headers map[string]string) (*core.Probe, error) {
	if p, ok := s.probes[rawURL]; ok {
		return p, nil
	}
	return &core.Probe{Status: 404, Body: "not found"}, nil
}

func (s *stubClient) Get(ctx context.Context, rawURL string, headers map[string]string) (*core.Probe, error) {
	return s.Do(ctx, "GET", rawURL, nil, headers)
}

func (s *stubClient) GetNoRedirect(ctx context.Context, rawURL string, headers map[string]string) (*core.Probe, error) {
	return s.Do(ctx, "GET", rawURL, nil, headers)
}

type sinkStub struct{ cands []*core.Candidate }

func (s *sinkStub) AddFinding(ctx context.Context, mc *core.ModuleContext, c *core.Candidate) error {
	s.cands = append(s.cands, c)
	return nil
}
func (s *sinkStub) AddAsset(ctx context.Context, mc *core.ModuleContext, a core.Asset) error {
	return nil
}

func TestModuleProducesFinding(t *testing.T) {
	target := "http://test.local"
	tpl := &Template{
		ID: "admin", Name: "Exposed admin panel", Category: "vuln", Mode: "safe",
		Severity: "medium", Paths: []string{"/admin", "/other"},
		Match: Match{Strategy: "any", Status: 200, Body: []string{"admin login"}},
	}
	tpl.Defaults()

	settings := core.DefaultSettings()
	settings.Target = target
	scope, err := core.NewScope(target, false)
	if err != nil {
		t.Fatal(err)
	}
	client := &stubClient{probes: map[string]*core.Probe{
		target + "/admin": {Status: 200, Body: "<html>Admin Login</html>"},
	}}
	sink := &sinkStub{}
	mc := core.NewModuleContext("test", &settings, scope, &core.EventBus{}, core.NewScanShared(), client, sink, nil)

	if err := (TemplateModule{T: tpl}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	if len(sink.cands) != 1 {
		t.Fatalf("expected exactly 1 finding, got %d", len(sink.cands))
	}
	c := sink.cands[0]
	if !c.Deterministic || c.Severity != core.SevMedium {
		t.Errorf("finding shape wrong: %+v", c)
	}
	if c.Kind != "template:admin" {
		t.Errorf("kind=%q", c.Kind)
	}
}
