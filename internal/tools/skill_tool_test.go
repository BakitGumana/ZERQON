package tools

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/IloveSinigang666/zerqon/internal/skills"
)

func writeSkillPack(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestSkillToolDirectNameAndUnknown(t *testing.T) {
	dir := t.TempDir()
	writeSkillPack(t, dir, "a.md", "---\nname: auth\ntags: [auth]\n---\nJWT body here.")
	s, err := skills.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	tool := &SkillTool{Store: s}

	res, err := tool.Run(context.Background(), &Env{}, json.RawMessage(`{"name":"auth"}`))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(res.Output), "JWT body") {
		t.Fatalf("body: %s", res.Output)
	}
	res, err = tool.Run(context.Background(), &Env{}, json.RawMessage(`{"name":"nope"}`))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(res.Output), "available: auth") {
		t.Fatalf("unknown pack output: %s", res.Output)
	}
}

func TestSkillToolQueryRetrieval(t *testing.T) {
	dir := t.TempDir()
	writeSkillPack(t, dir, "a.md", "---\nname: ssrf\ntags: [ssrf, callback]\n---\nCanary forms and internal targets.")
	s, _ := skills.Load(dir)
	tool := &SkillTool{Store: s}

	res, err := tool.Run(context.Background(), &Env{}, json.RawMessage(`{"query":"ssrf canary callbacks"}`))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(res.Output), "Canary forms") {
		t.Fatalf("query retrieval: %s", res.Output)
	}
	if _, err := tool.Run(context.Background(), &Env{}, json.RawMessage(`{}`)); err == nil {
		t.Fatal("no name and no query must fail")
	}
}

func TestSkillToolEmbeddingPath(t *testing.T) {
	dir := t.TempDir()
	writeSkillPack(t, dir, "a.md", "---\nname: auth\ntags: [auth]\n---\nauth")
	writeSkillPack(t, dir, "b.md", "---\nname: ssrf\ntags: [ssrf]\n---\nssrf")
	s, _ := skills.Load(dir)
	// Enrich with fixed vectors: auth -> +x, ssrf -> +y.
	s.EnrichVectors([][]float32{{1, 0}, {0, 1}})

	tool := &SkillTool{Store: s, Embed: func(ctx context.Context, texts []string) ([][]float32, error) {
		// The query "cross-site callback" lands near +y.
		return [][]float32{{0.1, 1}}, nil
	}}
	res, err := tool.Run(context.Background(), &Env{}, json.RawMessage(`{"query":"cross-site callback"}`))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(res.Output), "ssrf") {
		t.Fatalf("embedding retrieval picked: %s", res.Output)
	}
}

func TestSkillToolEmptyStore(t *testing.T) {
	tool := &SkillTool{Store: &skills.Store{}}
	res, err := tool.Run(context.Background(), &Env{}, json.RawMessage(`{"query":"x"}`))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(res.Output), "no skill packs are installed") {
		t.Fatalf("empty store output: %s", res.Output)
	}
}

func TestSkillToolTruncatesLongPacks(t *testing.T) {
	dir := t.TempDir()
	writeSkillPack(t, dir, "big.md", strings.Repeat("x", MaxSkillChars+500))
	s, _ := skills.Load(dir)
	tool := &SkillTool{Store: s}

	res, err := tool.Run(context.Background(), &Env{}, json.RawMessage(`{"name":"big"}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Output) > MaxSkillChars+200 {
		t.Fatalf("not truncated: %d", len(res.Output))
	}
	if !strings.Contains(string(res.Output), "truncated") {
		t.Fatal("truncation notice missing")
	}
}
