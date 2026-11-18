package detection

// FP/FN parity fixtures (Session 5 benchmarks): a regression table that
// pins the pipeline's honest behavior. False-positive rows MUST stay
// silent (or land on an honest non-vulnerable verdict); false-negative
// rows MUST be caught as vulnerable. If a future change makes the
// pipeline over- or under-report, this table breaks first.

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/IloveSinigang666/roastmywebsite/internal/core"
)

type parityCase struct {
	name     string
	cand     *core.Candidate
	mustFind bool         // false: must NOT be reported vulnerable
	verdict  core.Verdict // when mustFind, the required verdict
	contains string       // optional substring the suppression reason/title must carry
}

func parityFixtures() []parityCase {
	return []parityCase{
		// ---- false-positive side: never vulnerable ----
		{
			name: "benign payload identical to baseline (soft-404 shape)",
			cand: &core.Candidate{
				Title: "SQLi probe", Kind: "sqli-bool", Asset: "/items",
				Baseline: &core.Probe{Status: 200, Body: "<html>items page</html>"},
				Payload:  &core.Probe{Status: 200, Body: "<html>items page</html>"},
			},
			mustFind: false, contains: "soft-404",
		},
		{
			name: "WAF challenge on the payload probe",
			cand: &core.Candidate{
				Title: "XSS probe", Kind: "xss", Asset: "/search",
				Baseline: &core.Probe{Status: 200, Body: "<html>search page</html>"},
				Payload: &core.Probe{
					Status:  403,
					Headers: http.Header{"Server": []string{"cloudflare"}, "Cf-Ray": []string{"x"}},
					Body:    "Attention Required! | Cloudflare",
				},
			},
			mustFind: false, verdict: core.VerdictFiltered, contains: "waf",
		},
		{
			name: "server closed the connection (no evidence either way)",
			cand: &core.Candidate{
				Title: "SSRF probe", Kind: "ssrf", Asset: "/fetch",
				Baseline: &core.Probe{Status: 200, Body: "ok"},
				Payload:  nil,
			},
			mustFind: false,
		},
		{
			name: "header finding without any header change",
			cand: &core.Candidate{
				Title: "CSP missing", Kind: "headers", Asset: "/",
				Deterministic: true,
				Payload:       &core.Probe{Status: 200, Body: "x"},
			},
			mustFind: true, verdict: core.VerdictVulnerable,
		},
	}
}

func TestFPFNParity(t *testing.T) {
	sink := &Sink{VerifyRounds: 2}
	mc := mcFor()
	for _, tc := range parityFixtures() {
		if tc.cand.Payload == nil {
			continue // payload-less candidates are handled by modules, not verified here
		}
		f, suppressed, reason, err := sink.verify(context.Background(), mc, tc.cand)
		if err != nil {
			t.Errorf("%s: verify error: %v", tc.name, err)
			continue
		}
		if !tc.mustFind {
			if f != nil && f.Verdict == core.VerdictVulnerable {
				t.Errorf("%s: FALSE POSITIVE — reported vulnerable (verdict=%s, reason=%s)", tc.name, f.Verdict, reason)
			}
			if suppressed && tc.contains != "" && !strings.Contains(reason, tc.contains) {
				t.Errorf("%s: suppression reason %q must mention %q", tc.name, reason, tc.contains)
			}
			continue
		}
		if f == nil {
			t.Errorf("%s: FALSE NEGATIVE — no finding surfaced (suppressed=%v, reason=%s)", tc.name, suppressed, reason)
			continue
		}
		if tc.verdict != "" && f.Verdict != tc.verdict {
			t.Errorf("%s: verdict %s, want %s", tc.name, f.Verdict, tc.verdict)
		}
	}
}

// TestBooleanFNReproduced: a reproducible boolean differential MUST be
// caught — the pipeline's core promise against false negatives. With a
// module prior (the way the engine actually runs), it reaches vulnerable;
// with no prior it must at least reach suspected (the honest floor).
func TestBooleanFNReproduced(t *testing.T) {
	mc := mcFor()
	base := &core.Probe{Status: 200, Body: "<html><ul><li>Item 1</li><li>Item 2</li></ul></html>"}
	payload := &core.Probe{Status: 200, Body: "<html><div>error: query failed</div></html>"}
	resend := func(ctx context.Context) (*core.Probe, error) { return payload, nil }

	// with a module prior (how modules actually report)
	sink := &Sink{VerifyRounds: 2}
	f, suppressed, _, err := sink.verify(context.Background(), mc, &core.Candidate{
		Title: "boolean SQLi", Kind: "sqli-bool", Asset: "/items", Prior: 0.85,
		Baseline: base, Payload: payload, Resend: resend,
	})
	if err != nil {
		t.Fatal(err)
	}
	if suppressed || f == nil {
		t.Fatalf("reproducible differential must surface (suppressed=%v)", suppressed)
	}
	if f.Verdict != core.VerdictVulnerable {
		t.Errorf("reproducible differential (module prior) must be vulnerable, got %s (%.2f)", f.Verdict, f.Confidence)
	}

	// no prior at all: the honest floor is suspected — never silent
	sink2 := &Sink{VerifyRounds: 2}
	f2, suppressed2, _, err := sink2.verify(context.Background(), mc, &core.Candidate{
		Title: "boolean SQLi (no prior)", Kind: "sqli-bool", Asset: "/items",
		Baseline: base, Payload: payload, Resend: resend,
	})
	if err != nil {
		t.Fatal(err)
	}
	if suppressed2 || f2 == nil {
		t.Fatalf("reproducible differential without prior must still surface (suppressed=%v)", suppressed2)
	}
	if f2.Verdict != core.VerdictVulnerable && f2.Verdict != core.VerdictSuspected {
		t.Errorf("no-prior differential must reach at least suspected, got %s (%.2f)", f2.Verdict, f2.Confidence)
	}
}
