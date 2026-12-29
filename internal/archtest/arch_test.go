package archtest

// Architecture boundary tests: v1 (the module pipeline) and v2 (the AI-driven
// campaign engine) are separate runtimes. Shared packages are model-independent
// records/infrastructure. Evaluation harnesses (bench/lab) may import either
// runtime, but runtimes never import harnesses or each other.

import (
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
)

const modulePrefix = "github.com/IloveSinigang666/zerqon/"

type rule struct {
	pkg       string
	forbidden []string
}

func TestImportBoundaries(t *testing.T) {
	rules := []rule{
		{
			// v1 engine stays independent from v2 and from evaluation code.
			pkg: "internal/engine",
			forbidden: []string{
				"internal/orchestrator", "internal/knowledge",
				"internal/bench", "internal/lab",
			},
		},
		{
			// The canonical knowledge graph is model-independent.
			pkg: "internal/knowledge",
			forbidden: []string{
				"internal/orchestrator", "internal/llm", "internal/engine",
				"internal/bench", "internal/lab", "internal/cli", "internal/web",
			},
		},
		{
			// v2 never embeds the v1 engine or the evaluation harnesses.
			pkg: "internal/orchestrator",
			forbidden: []string{
				"internal/engine", "internal/bench", "internal/lab",
				"internal/cli", "internal/web",
			},
		},
	}
	root, err := repoRoot()
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rules {
		imports := packageImports(t, filepath.Join(root, filepath.FromSlash(r.pkg)))
		for _, bad := range r.forbidden {
			want := modulePrefix + bad
			if imports[want] {
				t.Errorf("%s must not import %s", r.pkg, want)
			}
		}
	}
}

func packageImports(t *testing.T, dir string) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	fset := token.NewFileSet()
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		f, perr := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
		if perr != nil {
			return perr
		}
		for _, imp := range f.Imports {
			v := strings.Trim(imp.Path.Value, `"`)
			if strings.HasPrefix(v, modulePrefix) {
				out[strings.TrimPrefix(v, modulePrefix)] = true
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("scan %s: %v", dir, err)
	}
	return out
}

func repoRoot() (string, error) {
	// go test runs in the package directory: internal/archtest.
	return filepath.Abs(filepath.Join("..", ".."))
}
