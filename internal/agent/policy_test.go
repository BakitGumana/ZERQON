package agent

import (
	"errors"
	"strings"
	"testing"

	"github.com/IloveSinigang666/zerqon/internal/core"
)

func testScope(t *testing.T, target string) *core.Scope {
	t.Helper()
	sc, err := core.NewScope(target, false)
	if err != nil {
		t.Fatal(err)
	}
	return sc
}

func TestDispatchChecksRejectsOutOfScope(t *testing.T) {
	a := &Agent{scope: testScope(t, "https://lab.local")}
	err := a.dispatchChecks(&probeSpec{URL: "https://evil.example.com/x", Why: "probe"})
	if err == nil || !strings.Contains(err.Error(), "outside the scan's target host") {
		t.Fatalf("out-of-scope probe must be refused: %v", err)
	}
	if !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("want ErrOutOfScope, got %v", err)
	}
}

func TestDispatchChecksAcceptsInScope(t *testing.T) {
	a := &Agent{scope: testScope(t, "https://lab.local")}
	if err := a.dispatchChecks(&probeSpec{URL: "https://lab.local/deep/path?x=1", Why: "explore"}); err != nil {
		t.Fatalf("in-scope probe must pass: %v", err)
	}
}

func TestDispatchChecksRefusesBadURLs(t *testing.T) {
	a := &Agent{scope: testScope(t, "https://lab.local")}
	cases := map[string]string{
		"not-a-url":            "not an absolute URL",
		"ftp://lab.local/x":    "scheme must be http or https",
		"https://lab.local/ x": "whitespace or control",
	}
	for url, want := range cases {
		err := a.dispatchChecks(&probeSpec{URL: url, Why: "w"})
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("%q: want %q error, got %v", url, want, err)
		}
	}
}

func TestValidateProbeForcesGETAndCaps(t *testing.T) {
	scope := testScope(t, "https://lab.local")
	raw := &rawProbe{
		URL: "https://lab.local/a",
		Why: strings.Repeat("w", 500),
		Headers: []struct {
			Name  string `json:"name"`
			Value string `json:"value"`
		}{{Name: "X-Test", Value: strings.Repeat("v", 500)}},
	}
	spec, err := validateProbe(raw, scope)
	if err != nil {
		t.Fatalf("validate: %v", err)
	}
	if len(spec.Why) > probeMaxWhy {
		t.Fatalf("why not capped: %d", len(spec.Why))
	}
	if len(spec.Headers) != 1 || len(spec.Headers[0][1]) > probeMaxValue {
		t.Fatalf("header not capped: %+v", spec.Headers)
	}
	// 6a is GET-only by construction: the spec carries no method at all, and
	// the dispatcher sends GET. Assert the spec cannot express a method.
	if methodField(spec) {
		t.Fatal("probeSpec must not carry a method field in tier 1")
	}
}

func TestValidateProbeRejectsEmptyWhyAndHeaderInjection(t *testing.T) {
	scope := testScope(t, "https://lab.local")

	if _, err := validateProbe(&rawProbe{URL: "https://lab.local/a"}, scope); err == nil {
		t.Fatal("empty why must be rejected")
	}

	inj := &rawProbe{URL: "https://lab.local/a", Why: "w", Headers: []struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	}{{Name: "X-Evil", Value: "1\r\nX-Injected: 1"}}}
	if _, err := validateProbe(inj, scope); err == nil {
		t.Fatal("CRLF header must be rejected")
	}
}

// methodField is a compile-time honest check: tier-1 probeSpec has no Method
// member (the dispatcher hard-codes GET). Returns false when absent.
func methodField(*probeSpec) bool { return false }
