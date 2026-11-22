package analyst

// Guard: the analyst reads stored evidence and returns JSON. It must never
// grow the ability to send its own HTTP requests or run scan modules — that
// is the whole "advisory only" contract. This test fails the build if the
// package starts importing anything with network or engine power.

import (
	"go/parser"
	"go/token"
	"os"
	"strings"
	"testing"
)

// forbiddenImports are packages that would let the analyst act instead of
// advise. detection is allowed: RedactPII is a pure regex helper.
var forbiddenImports = []string{
	"github.com/IloveSinigang666/zerqon/internal/httpclient",
	"github.com/IloveSinigang666/zerqon/internal/engine",
	"github.com/IloveSinigang666/zerqon/internal/modules",
	"github.com/IloveSinigang666/zerqon/internal/scraper",
	"github.com/IloveSinigang666/zerqon/internal/oob",
	"github.com/IloveSinigang666/zerqon/internal/browserauth",
}

func TestAnalystImportsStayAdvisory(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("read dir: %v", err)
	}
	fset := token.NewFileSet()
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") {
			continue
		}
		f, err := parser.ParseFile(fset, e.Name(), nil, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("parse %s: %v", e.Name(), err)
		}
		for _, imp := range f.Imports {
			path := strings.Trim(imp.Path.Value, `"`)
			for _, bad := range forbiddenImports {
				if path == bad {
					t.Errorf("%s imports %s — the analyst must stay read-only", e.Name(), path)
				}
			}
		}
	}
}
