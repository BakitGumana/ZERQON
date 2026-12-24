// Package skills is the knowledge-pack system (roadmap phase 3): markdown
// playbooks the exploiter loads on demand, so its context carries expertise
// only when it is relevant - the token-economical alternative to stuffing
// every methodology into the system prompt.
//
// A pack is one markdown file with optional front matter:
//
//	---
//	name: sqli-deep
//	tags: [sqli, injection, sqlmap, oob]
//	---
//	body...
//
// Retrieval has two tiers: keyword scoring (pure string work, always
// available) and, when the run has an embedding model, cosine similarity
// over pre-computed vectors. Both score the same corpus; the store prefers
// embeddings when Enrich has run.
package skills

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode"

	"github.com/IloveSinigang666/zerqon/internal/llm"
)

// Skill is one loaded pack.
type Skill struct {
	Name string   `json:"name"`
	Path string   `json:"path"`
	Tags []string `json:"tags,omitempty"`
	Body string   `json:"-"`
}

// Store holds the loaded corpus plus optional embedding vectors.
type Store struct {
	skills []Skill
	// vectors[i] corresponds to skills[i]; nil until Enrich runs.
	vectors [][]float32
}

// DefaultDir is where packs ship with the repo.
const DefaultDir = "templates/skills"

// DirFromEnv resolves the pack directory: ZERQON_SKILLS_DIR, else the
// repo-shipped default.
func DirFromEnv() string {
	if d := strings.TrimSpace(os.Getenv("ZERQON_SKILLS_DIR")); d != "" {
		return d
	}
	return DefaultDir
}

// Load reads every .md pack under dir (non-recursive). An empty or missing
// directory is an empty store, not an error - skills are an enhancement,
// and a run without packs must still run.
func Load(dir string) (*Store, error) {
	s := &Store{}
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return s, nil
		}
		return nil, fmt.Errorf("skills: read %s: %w", dir, err)
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(strings.ToLower(e.Name()), ".md") {
			continue
		}
		path := filepath.Join(dir, e.Name())
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("skills: read %s: %w", path, err)
		}
		sk, err := parsePack(path, data)
		if err != nil {
			return nil, err
		}
		s.skills = append(s.skills, sk)
	}
	return s, nil
}

// parsePack splits front matter from the body. Name falls back to the
// filename; tags default to derived keywords from the filename.
func parsePack(path string, data []byte) (Skill, error) {
	text := string(data)
	sk := Skill{Path: path, Name: strings.TrimSuffix(filepath.Base(path), ".md")}
	body := text
	if strings.HasPrefix(text, "---") {
		if end := strings.Index(text[3:], "\n---"); end >= 0 {
			front := text[3 : 3+end]
			body = strings.TrimSpace(text[3+end+4:])
			for _, line := range strings.Split(front, "\n") {
				line = strings.TrimSpace(line)
				switch {
				case strings.HasPrefix(line, "name:"):
					if v := strings.TrimSpace(strings.TrimPrefix(line, "name:")); v != "" {
						sk.Name = v
					}
				case strings.HasPrefix(line, "tags:"):
					// TrimSpace BEFORE the bracket trim: "[a, b]" arrives as
					// " [a, b]" and Trim only strips from the ends.
					raw := strings.Trim(strings.TrimSpace(strings.TrimPrefix(line, "tags:")), "[]")
					for _, t := range strings.Split(raw, ",") {
						if t = strings.TrimSpace(t); t != "" {
							sk.Tags = append(sk.Tags, t)
						}
					}
				}
			}
		}
	}
	if strings.TrimSpace(body) == "" {
		return Skill{}, fmt.Errorf("skills: %s has an empty body", path)
	}
	sk.Body = body
	return sk, nil
}

// Count returns the number of loaded packs.
func (s *Store) Count() int { return len(s.skills) }

// EnrichVectors installs pre-computed vectors directly (tests, or callers
// that computed embeddings elsewhere). Order must match the loaded packs.
func (s *Store) EnrichVectors(vectors [][]float32) {
	if len(vectors) == len(s.skills) {
		s.vectors = vectors
	}
}

// Names lists pack names (for the briefing's catalog line).
func (s *Store) Names() []string {
	out := make([]string, 0, len(s.skills))
	for _, sk := range s.skills {
		out = append(out, sk.Name)
	}
	sort.Strings(out)
	return out
}

// Get returns one pack by name (the model's direct path).
func (s *Store) Get(name string) (Skill, bool) {
	for _, sk := range s.skills {
		if strings.EqualFold(sk.Name, name) {
			return sk, true
		}
	}
	return Skill{}, false
}

// Enrich pre-computes embedding vectors for the corpus. Optional: without
// it, retrieval falls back to keyword scoring. Failures degrade honestly -
// the store stays keyword-scored, Enrich returns the error for the caller
// to log.
func (s *Store) Enrich(ctx context.Context, client llm.Client) error {
	if client == nil || len(s.skills) == 0 {
		return nil
	}
	texts := make([]string, len(s.skills))
	for i, sk := range s.skills {
		// Embed tags + name + a body prefix: the discriminative part of a
		// pack is its scope, not its full text.
		texts[i] = sk.Name + " " + strings.Join(sk.Tags, " ") + " " + prefix(sk.Body, 1200)
	}
	vecs, err := client.Embed(ctx, texts)
	if err != nil {
		return fmt.Errorf("skills: embed: %w", err)
	}
	if len(vecs) != len(s.skills) {
		return fmt.Errorf("skills: embed returned %d vectors for %d packs", len(vecs), len(s.skills))
	}
	s.vectors = vecs
	return nil
}

func prefix(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// Relevant returns the top-k packs for a query by keyword scoring.
// k <= 0 means 1.
func (s *Store) Relevant(query string, k int) []Skill {
	return s.relevantScored(func(sk Skill) float64 {
		return keywordScore(tokenize(query), sk)
	}, k)
}

// RelevantWithVector returns the top-k packs by cosine similarity against a
// pre-embedded query vector (the tool embeds the query via the run's model;
// Enrich must have run first). Falls back to nothing when vectors are
// absent - the caller then uses Relevant.
func (s *Store) RelevantWithVector(queryVec []float32, k int) []Skill {
	if s.vectors == nil {
		return nil
	}
	return s.relevantScored(func(sk Skill) float64 {
		i := s.indexOf(sk)
		if i < 0 || i >= len(s.vectors) {
			return 0
		}
		return cosine(queryVec, s.vectors[i])
	}, k)
}

func (s *Store) indexOf(sk Skill) int {
	for i := range s.skills {
		if s.skills[i].Path == sk.Path {
			return i
		}
	}
	return -1
}

// relevantScored ranks the corpus by a scorer and returns the top k.
func (s *Store) relevantScored(score func(Skill) float64, k int) []Skill {
	if len(s.skills) == 0 {
		return nil
	}
	if k <= 0 {
		k = 1
	}
	type scored struct {
		idx   int
		score float64
	}
	scores := make([]scored, 0, len(s.skills))
	for i, sk := range s.skills {
		scores = append(scores, scored{idx: i, score: score(sk)})
	}
	sort.SliceStable(scores, func(a, b int) bool { return scores[a].score > scores[b].score })
	out := make([]Skill, 0, k)
	for _, sc := range scores {
		if len(out) >= k {
			break
		}
		out = append(out, s.skills[sc.idx])
	}
	return out
}

// cosine similarity over two equal-length vectors; 0 on mismatch.
func cosine(a, b []float32) float64 {
	if len(a) == 0 || len(a) != len(b) {
		return 0
	}
	var dot, na, nb float64
	for i := range a {
		dot += float64(a[i]) * float64(b[i])
		na += float64(a[i]) * float64(a[i])
		nb += float64(b[i]) * float64(b[i])
	}
	if na == 0 || nb == 0 {
		return 0
	}
	return dot / (sqrt(na) * sqrt(nb))
}

func sqrt(x float64) float64 {
	// Newton's method - avoids importing math for one function.
	if x <= 0 {
		return 0
	}
	z := x
	for i := 0; i < 40; i++ {
		z = (z + x/z) / 2
	}
	return z
}

// ScoreQuery is the keyword scorer exposed for tests and the tool's blend.
func ScoreQuery(query string, sk Skill) float64 {
	return keywordScore(tokenize(query), sk)
}

// keywordScore: tag hits weigh most (they are curated), then name, then
// body term overlap. Pure string work - no model needed.
func keywordScore(queryTokens []string, sk Skill) float64 {
	if len(queryTokens) == 0 {
		return 0
	}
	nameTokens := tokenize(sk.Name)
	tagSet := map[string]bool{}
	for _, t := range sk.Tags {
		tagSet[strings.ToLower(t)] = true
		for _, part := range tokenize(t) {
			tagSet[part] = true
		}
	}
	bodyTokens := tokenize(prefix(sk.Body, 4000))
	bodySet := map[string]bool{}
	for _, t := range bodyTokens {
		bodySet[t] = true
	}
	score := 0.0
	for _, q := range queryTokens {
		switch {
		case tagSet[q]:
			score += 3
		case containsToken(nameTokens, q):
			score += 2
		case bodySet[q]:
			score += 1
		}
	}
	return score / float64(len(queryTokens))
}

func containsToken(tokens []string, want string) bool {
	for _, t := range tokens {
		if t == want {
			return true
		}
	}
	return false
}

// tokenize lowercases and splits on non-letters, dropping 1-char tokens.
func tokenize(s string) []string {
	fields := strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r)
	})
	out := make([]string, 0, len(fields))
	for _, f := range fields {
		if len([]rune(f)) > 1 {
			out = append(out, f)
		}
	}
	return out
}
