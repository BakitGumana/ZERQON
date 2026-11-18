package vuln

// Sink-targeted dom_xss tests (Session 5): the brain's JS intel turns
// client-side parameter sources into injection points, and the sink
// class (html vs exec) picks the payload variant. Pure-function tests —
// no browser needed.

import (
	"strings"
	"testing"

	"github.com/IloveSinigang666/roastmywebsite/internal/core"
)

func TestClassifySinks(t *testing.T) {
	cases := []struct {
		name  string
		intel []core.IntelEntry
		want  string
	}{
		{"innerHTML", []core.IntelEntry{{Kind: "sink", Value: ".innerHTML ="}}, "html"},
		{"document.write", []core.IntelEntry{{Kind: "sink", Value: "document.write("}}, "html"},
		{"eval", []core.IntelEntry{{Kind: "sink", Value: "eval("}}, "exec"},
		{"new Function", []core.IntelEntry{{Kind: "sink", Value: "new Function("}}, "exec"},
		{"setTimeout string", []core.IntelEntry{{Kind: "sink", Value: `setTimeout("`}}, "exec"},
		{"both: html wins", []core.IntelEntry{{Kind: "sink", Value: "eval("}, {Kind: "sink", Value: ".innerHTML ="}}, "html"},
		{"no sinks", []core.IntelEntry{{Kind: "param", Value: "q"}}, ""},
		{"unrelated intel", []core.IntelEntry{{Kind: "endpoint", Value: "/api/x"}}, ""},
	}
	for _, c := range cases {
		if got := classifySinks(c.intel); got != c.want {
			t.Errorf("%s: classifySinks = %q, want %q", c.name, got, c.want)
		}
	}
}

func TestIntelDomTargets(t *testing.T) {
	settings := core.DefaultSettings()
	settings.Target = "https://t.example"
	mc, _ := vulnHarnessWithSettings(t, &settings)

	// the site's JS reads "returnUrl" (a source) and feeds .innerHTML (a
	// sink); the crawler never saw returnUrl as a query param
	mc.Shared.AddPage("https://t.example/account")
	mc.Shared.AddPage("https://t.example/about")
	mc.Shared.SetBrain(&core.TargetModel{
		Intel: []core.IntelEntry{
			{Kind: "param", Value: "returnUrl", File: "/static/app.js"},
			{Kind: "sink", Value: ".innerHTML =", File: "/static/app.js"},
			{Kind: "param", Value: "returnUrl", File: "/static/app.js"}, // dup: ignored
		},
	})

	tg, kind := intelDomTargets(mc)
	if kind != "html" {
		t.Errorf("sink class = %q, want html", kind)
	}
	if len(tg) == 0 {
		t.Fatal("expected intel-derived targets")
	}
	for _, target := range tg {
		if !target.fromJS {
			t.Errorf("target %s %q not tagged fromJS", target.u, target.name)
		}
		if target.name != "returnUrl" {
			t.Errorf("unexpected intel param %q", target.name)
		}
		if !strings.Contains(target.u, "t.example") {
			t.Errorf("intel target off-target: %s", target.u)
		}
	}
	// the /account page (privileged, likely hosts the JS) or /about — but
	// at most 5 targets and never the /about page twice
	if len(tg) > 5 {
		t.Errorf("intel targets must stay bounded, got %d", len(tg))
	}
}

func TestIntelDomTargetsRespectsCoverage(t *testing.T) {
	settings := core.DefaultSettings()
	settings.Target = "https://t.example"
	mc, _ := vulnHarnessWithSettings(t, &settings)

	// returnUrl already crawled as a query param on /account: the intel
	// pass must NOT duplicate it for that page
	mc.Shared.AddPage("https://t.example/account")
	mc.Shared.AddParams("https://t.example/account", "returnUrl")
	mc.Shared.SetBrain(&core.TargetModel{
		Intel: []core.IntelEntry{{Kind: "param", Value: "returnUrl"}},
	})

	tg, _ := intelDomTargets(mc)
	for _, target := range tg {
		if target.u == "https://t.example/account" {
			t.Errorf("duplicated a crawled param as intel target: %+v", target)
		}
	}
}

func TestExecCanarySetsSameMarker(t *testing.T) {
	// the exec canary must set the SAME marker the detector checks
	if !strings.Contains(execCanaryPayload, canaryJS) {
		t.Errorf("exec canary %q must set the canary marker %q", execCanaryPayload, canaryJS)
	}
	// and must be pure JS (no HTML breakout) so eval-family sinks accept it
	if strings.Contains(execCanaryPayload, "<") || strings.Contains(execCanaryPayload, `"`) {
		t.Errorf("exec canary must be HTML-free plain JS: %q", execCanaryPayload)
	}
}
