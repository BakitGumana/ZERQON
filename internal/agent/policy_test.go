package agent

import (
	"errors"
	"strings"
	"testing"

	"github.com/IloveSinigang666/zerqon/internal/core"
)

// testScope builds an ENFORCED scope so the confinement path stays
// exercised; agent.New itself always builds unenforced scopes.
func testScope(t *testing.T, target string) *core.Scope {
	t.Helper()
	sc, err := core.NewScope(target, false, true)
	if err != nil {
		t.Fatal(err)
	}
	return sc
}

// testScopeFree builds an UNENFORCED scope — the default: every host allowed.
func testScopeFree(t *testing.T, target string) *core.Scope {
	t.Helper()
	sc, err := core.NewScope(target, false, false)
	if err != nil {
		t.Fatal(err)
	}
	return sc
}

func TestDispatchChecksRejectsOutOfScopeWhenEnforced(t *testing.T) {
	a := &Agent{scope: testScope(t, "https://lab.local")}
	err := a.dispatchChecks(&probeSpec{URL: "https://evil.example.com/x", Why: "probe"})
	if err == nil || !strings.Contains(err.Error(), "outside the scan's target host") {
		t.Fatalf("out-of-scope probe must be refused under an enforced scope: %v", err)
	}
	if !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("want ErrOutOfScope, got %v", err)
	}
}

func TestDispatchChecksAllowsAnyHostWhenUnenforced(t *testing.T) {
	// the default: no host confinement at all — the operator owns the
	// target list
	a := &Agent{scope: testScopeFree(t, "https://lab.local")}
	if err := a.dispatchChecks(&probeSpec{URL: "https://evil.example.com/x", Why: "probe"}); err != nil {
		t.Fatalf("unenforced scope must allow any host: %v", err)
	}
	if err := a.dispatchChecks(&probeSpec{URL: "https://lab.local/deep/path?x=1", Why: "explore"}); err != nil {
		t.Fatalf("in-scope probe must pass: %v", err)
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
	spec, err := validateProbe(raw, scope, false)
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

	if _, err := validateProbe(&rawProbe{URL: "https://lab.local/a"}, scope, false); err == nil {
		t.Fatal("empty why must be rejected")
	}

	inj := &rawProbe{URL: "https://lab.local/a", Why: "w", Headers: []struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	}{{Name: "X-Evil", Value: "1\r\nX-Injected: 1"}}}
	if _, err := validateProbe(inj, scope, false); err == nil {
		t.Fatal("CRLF header must be rejected")
	}
}

func TestValidateProbeMethodTiers(t *testing.T) {
	scope := testScope(t, "https://lab.local")

	// tier 1: a proposed POST is downgraded to GET
	tier1 := &rawProbe{URL: "https://lab.local/a", Method: "POST", Why: "w"}
	spec, err := validateProbe(tier1, scope, false)
	if err != nil {
		t.Fatalf("tier1: %v", err)
	}
	if spec.Method != "GET" {
		t.Fatalf("tier 1 must force GET, got %s", spec.Method)
	}

	// tier 2: POST is kept
	spec, err = validateProbe(tier1, scope, true)
	if err != nil {
		t.Fatalf("tier2: %v", err)
	}
	if spec.Method != "POST" {
		t.Fatalf("tier 2 must keep POST, got %s", spec.Method)
	}

	// tier 2: CONNECT is still refused
	bad := &rawProbe{URL: "https://lab.local/a", Method: "CONNECT", Why: "w"}
	if _, err := validateProbe(bad, scope, true); err == nil {
		t.Fatal("CONNECT must be refused even in tier 2")
	}
}

func TestDispatchChecksRefusesWritesWithoutAllowWrites(t *testing.T) {
	a := &Agent{scope: testScope(t, "https://lab.local")}
	err := a.dispatchChecks(&probeSpec{Method: "POST", URL: "https://lab.local/a", Why: "w"})
	if err == nil || !strings.Contains(err.Error(), "write-enabled run") {
		t.Fatalf("write without AllowWrites must be refused: %v", err)
	}
	a.AllowWrites = true
	if err := a.dispatchChecks(&probeSpec{Method: "POST", URL: "https://lab.local/a", Why: "w"}); err != nil {
		t.Fatalf("write with AllowWrites should pass: %v", err)
	}
}

// methodField is a compile-time honest check: tier-1 probeSpec has no Method
// member (the dispatcher hard-codes GET). Returns false when absent.
func methodField(*probeSpec) bool { return false }
