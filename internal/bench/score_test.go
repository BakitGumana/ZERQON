package bench

// Scoring tests for the shared pure matcher: path matching must reflect
// what the finding's evidence actually probed - the v1 pipeline's
// structured "probe URL:" note line, or the URLs embedded in the v2
// exploiter's tool-evidence notes - never title prose alone.

import (
	"strings"
	"testing"

	"github.com/IloveSinigang666/zerqon/internal/core"
)

func TestProbeURLsOfEvidence(t *testing.T) {
	// v1 convention: the structured note line wins, exactly as before.
	v1 := core.Finding{
		Asset: "http://t",
		Evidence: []core.Evidence{
			{Kind: "note", Content: "probe URL: http://t/.env"},
		},
	}
	urls := ProbeURLsOf(v1)
	if len(urls) != 1 || urls[0] != "http://t/.env" {
		t.Fatalf("v1 probe url changed: %v", urls)
	}
	// v2: the tool-evidence note embeds the probed URL in prose; the
	// finding's asset is the site root.
	v2 := core.Finding{
		Asset: "http://t",
		Evidence: []core.Evidence{
			{Kind: "note", Content: "exploiter run t\ntool evidence: batch_probe on http://t/.env: two GET variants (baseline-get, confirm-get) both returned status=200 (traffic abc, def)."},
			{Kind: "traffic", Content: `{"traffic_id":"abc"}`},
		},
	}
	urls = ProbeURLsOf(v2)
	if len(urls) != 1 || urls[0] != "http://t/.env" {
		t.Fatalf("v2 note url not extracted: %v", urls)
	}
	// No evidence: the asset is the only known URL.
	if got := ProbeURLsOf(core.Finding{Asset: "http://t/x"}); len(got) != 0 {
		t.Fatalf("asset must not appear in the probe set: %v", got)
	}
}

func TestScorePathMatchingUsesProbeEvidence(t *testing.T) {
	c := Case{
		Name: "path-match",
		Planted: []Planted{
			{Path: "/.env", Verdict: "suspected"},
			{Path: "/clean", Negative: true},
		},
	}
	// The finding's asset is the site root, but its evidence probed /.env:
	// the positive label is recalled, and the finding is not an FP.
	rootFinding := core.Finding{
		Title: "Environment file /.env exposed", Asset: "http://t",
		Verdict: core.VerdictSuspected, Module: "exploiter",
		Evidence: []core.Evidence{
			{Kind: "note", Content: "tool evidence: batch_probe on http://t/.env: status=200 (traffic abc)."},
		},
	}
	sc := ScoreFindings(c, []core.Finding{rootFinding})
	if sc.Recall != 1 {
		t.Fatalf("recall = %.2f, want 1 (evidence probed the planted path)", sc.Recall)
	}
	if len(sc.FPFindings) != 0 {
		t.Fatalf("evidence-backed finding counted as FP: %v", sc.FPFindings)
	}
	if len(sc.Negatives) != 1 || sc.Negatives[0].Hit {
		t.Fatalf("clean path must stay silent: %+v", sc.Negatives)
	}
	// A finding whose evidence probed the NEGATIVE path is a hard
	// negative hit - honest, both directions.
	badFinding := core.Finding{
		Title: "Root page interesting", Asset: "http://t",
		Verdict: core.VerdictSuspected, Module: "exploiter",
		Evidence: []core.Evidence{
			{Kind: "note", Content: "tool evidence: fetch on http://t/clean: status=200."},
		},
	}
	sc2 := ScoreFindings(c, []core.Finding{badFinding})
	if sc2.Recall != 0 {
		t.Fatalf("unplanted finding must not recall: %.2f", sc2.Recall)
	}
	if len(sc2.Negatives) != 1 || !sc2.Negatives[0].Hit {
		t.Fatalf("probing a negative path must count as a hit: %+v", sc2.Negatives)
	}
	// Title-only mentions never match: no gaming the scorer.
	titleOnly := core.Finding{
		Title: "Environment file /.env exposed somewhere", Asset: "http://t/other",
		Verdict: core.VerdictSuspected, Module: "exploiter",
		Evidence: []core.Evidence{{Kind: "note", Content: "no urls here"}},
	}
	sc3 := ScoreFindings(c, []core.Finding{titleOnly})
	if sc3.Recall != 0 || len(sc3.FPFindings) != 1 {
		t.Fatalf("title-only mention must not match: recall=%.2f fp=%d", sc3.Recall, len(sc3.FPFindings))
	}
	_ = strings.TrimSpace("")
}
