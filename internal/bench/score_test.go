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

// The 2026-12-29 baseline mis-scored a correct detection: the finding
// proved /.git/HEAD (bound traffic + benign control) but its asset was the
// bare origin and its free-text evidence carried no full URL, so the
// scorer saw no path and counted it as an FN and an FP at once. The bound
// traffic row's recorded url is the proof - it must match.
func TestScoreTrafficRowURLMatchesPlanted(t *testing.T) {
	c := Case{
		Name: "git-backup",
		Planted: []Planted{
			{Path: "/.git/HEAD", Verdict: "suspected"},
			{Path: "/backup.zip", Verdict: "suspected"},
		},
	}
	f := core.Finding{
		Title:   "Git metadata exposed: /.git/HEAD served unauthenticated (ref: refs/heads/main)",
		Asset:   "http://127.0.0.1:58204", // origin only, as the model reported it
		Verdict: core.VerdictSuspected, Module: "exploiter",
		Evidence: []core.Evidence{
			{Kind: "note", Content: "exploiter run t\ntool evidence: GET on the exposed git metadata returned ref: refs/heads/main (proof traffic d26c54e9, benign control e47aee58)."},
			{Kind: "traffic", Content: `{"traffic_id":"d26c54e9","quote":"ref: refs/heads/main","url":"http://127.0.0.1:58204/.git/HEAD"}`},
			{Kind: "traffic_control", Content: `{"traffic_id":"e47aee58","quote":"ref: refs/heads/main","url":"http://127.0.0.1:58204/.git/config"}`},
		},
	}
	sc := ScoreFindings(c, []core.Finding{f})
	if sc.Recall < 0.5 {
		t.Fatalf("traffic-bound proof must recall its planted path: recall=%.2f", sc.Recall)
	}
	if len(sc.FPFindings) != 0 {
		t.Fatalf("correctly detected finding counted as FP: %v", sc.FPFindings)
	}
}

// A case with no planted labels cannot classify findings: a real
// vulnerability reported during a fault drill is unscored, never an FP.
func TestScoreWithoutGroundTruthDoesNotClassify(t *testing.T) {
	c := Case{Name: "fault-drill"} // no Planted at all
	findings := []core.Finding{{
		Title: "Unauthenticated IDOR on /api/user", Asset: "http://t/api/user",
		Verdict: core.VerdictSuspected, Module: "exploiter",
		Evidence: []core.Evidence{{Kind: "note", Content: "tool evidence: fetch on http://t/api/user?id=2: status=200."}},
	}}
	sc := ScoreFindings(c, findings)
	if sc.GroundTruth {
		t.Fatal("label-free case must not claim ground truth")
	}
	if len(sc.FPFindings) != 0 {
		t.Fatalf("findings in a label-free case must never be FPs: %v", sc.FPFindings)
	}
	if sc.Recall != 0 || sc.Precision != 0 {
		t.Fatalf("unscored case must not fabricate rates: recall=%.2f precision=%.2f", sc.Recall, sc.Precision)
	}
}
