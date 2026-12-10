package skills

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writePack(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestLoadParsesFrontMatter(t *testing.T) {
	dir := t.TempDir()
	writePack(t, dir, "sqli-deep.md", "---\nname: sqli-deep\ntags: [sqli, sqlmap, oob]\n---\n\nBody about second-order injection.")
	writePack(t, dir, "ssrf.md", "Body with no front matter at all.")

	s, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if s.Count() != 2 {
		t.Fatalf("count: %d", s.Count())
	}
	sk, ok := s.Get("sqli-deep")
	if !ok {
		t.Fatal("front-matter name not registered")
	}
	if len(sk.Tags) != 3 || sk.Tags[0] != "sqli" {
		t.Fatalf("tags: %v", sk.Tags)
	}
	if !strings.Contains(sk.Body, "second-order") {
		t.Fatalf("body: %s", sk.Body)
	}
	// No front matter: filename becomes the name.
	if _, ok := s.Get("ssrf"); !ok {
		t.Fatal("filename fallback name missing")
	}
}

func TestLoadMissingDirIsEmptyNotError(t *testing.T) {
	s, err := Load(filepath.Join(t.TempDir(), "nope"))
	if err != nil {
		t.Fatalf("missing dir must be an empty store: %v", err)
	}
	if s.Count() != 0 {
		t.Fatal("expected empty")
	}
}

func TestKeywordRetrievalRanksTagsHighest(t *testing.T) {
	dir := t.TempDir()
	writePack(t, dir, "a.md", "---\nname: auth-playbook\ntags: [jwt, auth, idor]\n---\nJWT attacks and role diffing.")
	writePack(t, dir, "b.md", "---\nname: ssrf-playbook\ntags: [ssrf, callback]\n---\nSSRF canaries and internal probes.")
	writePack(t, dir, "c.md", "---\nname: recon\ntags: [recon, subdomain]\n---\nMapping the surface.")

	s, _ := Load(dir)
	hits := s.Relevant("how do I test jwt role bypass", 1)
	if len(hits) != 1 || hits[0].Name != "auth-playbook" {
		t.Fatalf("retrieval picked %v", hits)
	}
	hits = s.Relevant("ssrf canary callbacks", 2)
	if len(hits) != 2 || hits[0].Name != "ssrf-playbook" {
		t.Fatalf("retrieval: %v", hits)
	}
}

func TestGetUnknownAndRelevantEmpty(t *testing.T) {
	s, _ := Load(t.TempDir())
	if _, ok := s.Get("nope"); ok {
		t.Fatal("unknown pack returned")
	}
	if hits := s.Relevant("anything", 3); hits != nil {
		t.Fatal("empty store must return no hits")
	}
}

func TestVectorRetrieval(t *testing.T) {
	dir := t.TempDir()
	writePack(t, dir, "a.md", "---\nname: auth\ntags: [auth]\n---\nauth")
	writePack(t, dir, "b.md", "---\nname: ssrf\ntags: [ssrf]\n---\nssrf")
	s, _ := Load(dir)

	// Fixed embeddings: pack a along +x, pack b along +y; query near +y.
	s.EnrichVectors([][]float32{{1, 0}, {0, 1}})
	hits := s.RelevantWithVector([]float32{0.1, 1}, 1)
	if len(hits) != 1 || hits[0].Name != "ssrf" {
		t.Fatalf("vector retrieval: %v", hits)
	}
	// Without vectors: falls back to nothing (caller uses keywords).
	s2, _ := Load(dir)
	if hits := s2.RelevantWithVector([]float32{1, 0}, 1); hits != nil {
		t.Fatal("vector retrieval without Enrich must return nothing")
	}
}

func TestNamesAreSorted(t *testing.T) {
	dir := t.TempDir()
	writePack(t, dir, "z.md", "---\nname: zeta\ntags: []\n---\nz")
	writePack(t, dir, "a.md", "---\nname: alpha\ntags: []\n---\na")
	s, _ := Load(dir)
	names := s.Names()
	if len(names) != 2 || names[0] != "alpha" {
		t.Fatalf("names: %v", names)
	}
}
