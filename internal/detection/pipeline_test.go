package detection

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"strings"

	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/storage"
)

// staticServer serves a fixed body with the given status.
func staticServer(t *testing.T, status int, body string) *httptest.Server {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(s.Close)
	return s
}

func mcFor() *core.ModuleContext {
	settings := core.DefaultSettings()
	settings.VerifyRounds = 2
	return &core.ModuleContext{Settings: &settings, Module: "test"}
}

// flakyServer returns a challenge page on the first hit, real content after.
func flakyServer(t *testing.T, challenge, real string) *httptest.Server {
	t.Helper()
	first := true
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if first {
			first = false
			w.WriteHeader(503)
			_, _ = w.Write([]byte(challenge))
			return
		}
		_, _ = w.Write([]byte(real))
	}))
	t.Cleanup(s.Close)
	return s
}

func TestSinkSuppressesSoft404(t *testing.T) {
	page := "<html><body><h1>Not Found</h1><p>Sorry, that page does not exist</p></body></html>"
	sink := &Sink{}

	mc := mcFor()
	base := page
	payload := page // identical: classic soft-404
	cand := &core.Candidate{
		Title: "Fake exposed file", Kind: "exposed-file", Asset: "/backup.sql",
		Baseline: &core.Probe{Status: 200, Body: base},
		Payload:  &core.Probe{Status: 200, Body: payload},
	}
	f, suppressed, _, err := sink.verify(context.Background(), mc, cand)
	if err != nil {
		t.Fatal(err)
	}
	if !suppressed || f != nil {
		t.Errorf("identical baseline/payload must be suppressed, got finding=%v suppressed=%v", f, suppressed)
	}
}

func TestSinkVerifiesRealFinding(t *testing.T) {
	// Realistic evidence shape: baseline is the site's 404 page (a soft-404
	// probe), payload is the actual exposed directory listing (status 200).
	base := "<html><body><h1>404 Not Found</h1><p>Sorry, we could not find that page on our website.</p></body></html>"
	flagged := "<html><body><h1>index of /backup</h1><pre>dump.sql\nconfig.php\n.env</pre></body></html>"

	sink := &Sink{VerifyRounds: 2}
	mc := mcFor()
	cand := &core.Candidate{
		Title: "Exposed backup directory", Kind: "exposed-file", Asset: "/backup/", Severity: core.SevHigh,
		URL:      "http://test.local/backup/",
		Baseline: &core.Probe{Status: 404, Body: base},
		Payload:  &core.Probe{Status: 200, Body: flagged},
		Resend: func(ctx context.Context) (*core.Probe, error) {
			return &core.Probe{Status: 200, Body: flagged}, nil // deterministic server
		},
	}
	f, suppressed, _, err := sink.verify(context.Background(), mc, cand)
	if err != nil {
		t.Fatal(err)
	}
	if suppressed || f == nil {
		t.Fatal("real finding must not be suppressed")
	}
	if f.Verdict != core.VerdictVulnerable {
		t.Errorf("reproducible + distinct → vulnerable, got %s (conf %.2f)", f.Verdict, f.Confidence)
	}
	if f.Confidence < verdictVuln {
		t.Errorf("confidence should pass vulnerable threshold, got %.2f", f.Confidence)
	}
	if f.Fingerprint == "" {
		t.Error("finding must carry a fingerprint")
	}
	// evidence must include both a diff and a timeline row
	kinds := map[string]bool{}
	for _, e := range f.Evidence {
		kinds[e.Kind] = true
	}
	if !kinds["diff"] {
		t.Errorf("finding must include a diff evidence row, got %+v", f.Evidence)
	}
	if !kinds["timeline"] {
		t.Errorf("finding must include a timeline evidence row")
	}
}

func TestSinkInconclusiveOnFlakyServer(t *testing.T) {
	challenge := "Just a moment... verifying your browser"
	real := "<html><body>actual unique sensitive content 12345</body></html>"
	ts := flakyServer(t, challenge, real)

	sink := &Sink{VerifyRounds: 2}
	mc := mcFor()
	cand := &core.Candidate{
		Title: "Possibly exposed file", Kind: "exposed-file", Asset: "/.env",
		Baseline: &core.Probe{Status: 200, Body: "<html>normal page</html>"},
		Payload:  &core.Probe{Status: 200, Body: real},
		Resend: func(ctx context.Context) (*core.Probe, error) {
			// server alternates challenge/content → non-reproducible
			resp, err := http.Get(ts.URL)
			if err != nil {
				return nil, err
			}
			defer resp.Body.Close()
			buf := make([]byte, 4096)
			n, _ := resp.Body.Read(buf)
			return &core.Probe{Status: resp.StatusCode, Body: string(buf[:n])}, nil
		},
	}
	f, suppressed, _, err := sink.verify(context.Background(), mc, cand)
	if err != nil {
		t.Fatal(err)
	}
	if suppressed || f == nil {
		t.Fatal("flaky server must yield an inconclusive finding, not silence")
	}
	if f.Verdict != core.VerdictInconclusive {
		t.Errorf("unstable server → inconclusive, got %s", f.Verdict)
	}
}

func TestSinkFilteredByWAF(t *testing.T) {
	sink := &Sink{VerifyRounds: 2}
	mc := mcFor()
	cand := &core.Candidate{
		Title: "XSS attempt", Kind: "xss-reflected", Asset: "/search",
		Baseline: &core.Probe{Status: 200, Body: "<html>search page</html>"},
		Payload: &core.Probe{
			Status:  403,
			Headers: http.Header{"Server": []string{"cloudflare"}, "Cf-Ray": []string{"x"}},
			Body:    "Attention Required! | Cloudflare",
		},
	}
	f, suppressed, _, err := sink.verify(context.Background(), mc, cand)
	if err != nil {
		t.Fatal(err)
	}
	if suppressed || f == nil {
		t.Fatal("WAF-blocked probe must surface as filtered, not silence")
	}
	if f.Verdict != core.VerdictFiltered {
		t.Errorf("WAF block → filtered, got %s", f.Verdict)
	}
}

func TestSinkDeterministicSkipsRounds(t *testing.T) {
	sink := &Sink{VerifyRounds: 3}
	mc := mcFor()
	cand := &core.Candidate{
		Title: "Missing HSTS header", Kind: "missing-header", Asset: "/",
		Deterministic: true,
		Payload:       &core.Probe{Status: 200, Body: "no strict-transport-security here"},
	}
	f, suppressed, _, err := sink.verify(context.Background(), mc, cand)
	if err != nil {
		t.Fatal(err)
	}
	if suppressed || f == nil || f.Verdict != core.VerdictVulnerable || f.Confidence != 0.95 {
		t.Errorf("deterministic finding: f=%+v suppressed=%v err=%v", f, suppressed, err)
	}
}

// An Observation candidate (confirmed evidence, no exploit claim — e.g. an
// incomplete PEM block) keeps its severity but must never be asserted
// vulnerable.
func TestSinkObservationNeverVulnerable(t *testing.T) {
	sink := &Sink{VerifyRounds: 3}
	mc := mcFor()
	cand := &core.Candidate{
		Title: "Incomplete private key block", Kind: "secret:private-key-incomplete",
		Asset: "/bundle.js", Severity: core.SevInfo,
		Deterministic: true, Observation: true, Prior: 0.6,
		Payload: &core.Probe{Status: 200, Body: "-----BEGIN PRIVATE KEY----- … (redacted)"},
	}
	f, suppressed, _, err := sink.verify(context.Background(), mc, cand)
	if err != nil {
		t.Fatal(err)
	}
	if suppressed || f == nil {
		t.Fatalf("observation must be reported, got suppressed=%v f=%+v", suppressed, f)
	}
	if f.Verdict != core.VerdictInconclusive {
		t.Errorf("observation verdict = %s, want inconclusive", f.Verdict)
	}
	if f.Severity != core.SevInfo || f.Confidence != 0.6 {
		t.Errorf("severity/confidence must pass through: %s %.2f", f.Severity, f.Confidence)
	}
}

func TestSinkRespectsTriageMemory(t *testing.T) {
	sink := &Sink{VerifyRounds: 2, Triage: fakeTriage{"fp-hash": "false_positive"}}
	mc := mcFor()
	cand := &core.Candidate{
		Title: "Previously triaged FP", Kind: "exposed-file", Asset: "/wp-admin",
		Baseline: &core.Probe{Status: 200, Body: "page"},
		Payload:  &core.Probe{Status: 200, Body: "totally different sensitive content"},
	}
	cand.Fingerprint() // sanity
	// force the fingerprint to match fakeTriage
	cand.Module, cand.Asset, cand.Kind = "x", "", ""
	if got := cand.Fingerprint(); got != "fp-hash" {
		// fall back: implement TriageStatus by prefix match instead
		sink.Triage = fakeTriagePrefix{cand.Fingerprint(): "false_positive"}
	}
	f, suppressed, reason, err := sink.verify(context.Background(), mc, cand)
	if err != nil {
		t.Fatal(err)
	}
	if !suppressed || f != nil {
		t.Errorf("triaged FP must be suppressed: f=%v suppressed=%v", f, suppressed)
	}
	if reason == "" {
		t.Error("suppress reason should be recorded for events")
	}
}

type fakeTriage map[string]string

func (f fakeTriage) TriageStatus(fp string) (string, error) { return f[fp], nil }

type fakeTriagePrefix map[string]string

func (f fakeTriagePrefix) TriageStatus(fp string) (string, error) { return f[fp], nil }

// TestSinkPersistsSuppressed (v4 A2, H-06): a candidate the pipeline
// suppresses is persisted with its reason - the tool never hides a finding.
func TestSinkPersistsSuppressed(t *testing.T) {
	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "det.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	res := &core.ScanResult{ID: "55555555-5555-5555-5555-555555555555", Target: "t", Mode: "safe", Status: "completed"}
	if err := st.CreateScan(res); err != nil {
		t.Fatal(err)
	}

	sink := &Sink{Store: st, ScanID: res.ID}
	page := "<html><body><h1>Not Found</h1><p>Sorry, that page does not exist</p></body></html>"
	cand := &core.Candidate{
		Title: "Fake exposed file", Kind: "exposed-file", Asset: "/backup.sql",
		Baseline: &core.Probe{Status: 200, Body: page},
		Payload:  &core.Probe{Status: 200, Body: page}, // identical: classic soft-404
	}
	if err := sink.AddFinding(context.Background(), mcFor(), cand); err != nil {
		t.Fatal(err)
	}

	got, err := st.ListSuppressed(res.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("suppressed candidates = %d, want 1", len(got))
	}
	if got[0].Fingerprint != cand.Fingerprint() || got[0].Reason == "" {
		t.Fatalf("suppressed row missing fingerprint/reason: %+v", got[0])
	}
	if !strings.Contains(got[0].Candidate, "backup.sql") {
		t.Fatalf("candidate JSON must ride along for review: %s", got[0].Candidate)
	}
}

// TestBaselineReDerivation (v4 A3, H-02/H-30): a module supplying a WRONG
// baseline (a 500 error page as "control") can no longer launder garbage
// into a confident diff. verify() re-fetches independently; the fake
// baseline is discarded, and the payload vs real baseline comparison
// suppresses the candidate it would otherwise have promoted.
func TestBaselineReDerivation(t *testing.T) {
	realPage := "<html><body><h1>Welcome</h1><p>ordinary content</p></body></html>"
	srv := staticServer(t, 200, realPage)

	fakeBaseline := &core.Probe{Status: 500, Body: "Internal Server Error: malformed query"}
	payload := &core.Probe{Status: 200, Body: realPage}
	cand := &core.Candidate{
		Title: "Reflected XSS", Kind: "xss-reflect", Asset: "/search",
		URL:      srv.URL + "/search",
		Baseline: fakeBaseline,
		Payload:  payload,
		// the independent control: reality disagrees with the module's claim
		RefetchBaseline: func(ctx context.Context) (*core.Probe, error) {
			return &core.Probe{Status: 200, Body: realPage}, nil
		},
	}

	// WITHOUT re-derivation (nil RefetchBaseline): payload vs fake 500
	// baseline looks maximally different - the laundered path promotes it.
	sinkNaive := &Sink{}
	f, suppressed, _, err := sinkNaive.verify(context.Background(), mcFor(), func() *core.Candidate {
		c := *cand
		c.RefetchBaseline = nil
		return &c
	}())
	if err != nil {
		t.Fatal(err)
	}
	if suppressed || f == nil || f.Verdict == core.VerdictInconclusive {
		t.Fatalf("laundry control: naive path must promote, got suppressed=%v verdict=%v", suppressed, verdictOf(f))
	}

	// WITH re-derivation: fake baseline discarded, payload matches the real
	// page, so the finding is suppressed as indistinguishable from baseline.
	sink := &Sink{}
	f2, suppressed2, reason, err := sink.verify(context.Background(), mcFor(), cand)
	if err != nil {
		t.Fatal(err)
	}
	if !suppressed2 {
		t.Fatalf("re-derivation must catch the fake baseline (verdict=%v)", verdictOf(f2))
	}
	if reason == "" || !strings.Contains(reason, "soft-404") && !strings.Contains(reason, "indistinguishable") {
		t.Fatalf("honest reason expected, got %q", reason)
	}

	// AND the re-derivation tag path: a candidate whose payload genuinely
	// differs from the REAL baseline still lands, tagged baseline-rederived.
	evil := &core.Probe{Status: 200, Body: realPage + "<script>alert(1)</script><!-- zqmarker zqprobe -->"}
	candEvil := &core.Candidate{
		Title: "Reflected XSS", Kind: "xss-reflect", Asset: "/search",
		URL:      srv.URL + "/search",
		Baseline: fakeBaseline,
		Payload:  evil,
		Resend: func(ctx context.Context) (*core.Probe, error) {
			return evil, nil
		},
		RefetchBaseline: func(ctx context.Context) (*core.Probe, error) {
			return &core.Probe{Status: 200, Body: realPage}, nil
		},
	}
	f3, suppressed3, _, err := (&Sink{VerifyRounds: 2}).verify(context.Background(), mcFor(), candEvil)
	if err != nil {
		t.Fatal(err)
	}
	if suppressed3 {
		t.Fatalf("genuine finding must survive re-derivation")
	}
	foundTag := false
	for _, tag := range f3.Tags {
		if tag == "baseline-rederived" {
			foundTag = true
		}
	}
	if !foundTag {
		t.Fatalf("baseline-rederived tag missing from tags %v", f3.Tags)
	}
}

// TestBaselineRefetchFailureHonest (v4 A3): a failed re-fetch yields an
// honest inconclusive - never a confident verdict on an unverifiable base.
func TestBaselineRefetchFailureHonest(t *testing.T) {
	cand := &core.Candidate{
		Title: "Reflected XSS", Kind: "xss-reflect", Asset: "/search",
		Baseline: &core.Probe{Status: 200, Body: "<html>clean</html>"},
		Payload:  &core.Probe{Status: 200, Body: "<html>clean<script>zq</script></html>"},
		RefetchBaseline: func(ctx context.Context) (*core.Probe, error) {
			return nil, context.DeadlineExceeded
		},
	}
	f, suppressed, _, err := (&Sink{VerifyRounds: 0}).verify(context.Background(), mcFor(), cand)
	if err != nil {
		t.Fatal(err)
	}
	if suppressed || f == nil {
		t.Fatalf("refetch failure must surface a finding row (inconclusive), got suppressed=%v", suppressed)
	}
	if f.Verdict != core.VerdictInconclusive {
		t.Fatalf("verdict = %v, want inconclusive", f.Verdict)
	}
}

func verdictOf(f *core.Finding) core.Verdict {
	if f == nil {
		return ""
	}
	return f.Verdict
}

// TestCrossModuleDedupe (v4 A5, H-76): two modules reporting the same class
// on the same asset produce ONE finding with TWO evidence sources - not two
// rows. The root-cause hint tag rides on every finding.
func TestCrossModuleDedupe(t *testing.T) {
	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "dedupe.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	res := &core.ScanResult{ID: "66666666-6666-6666-6666-666666666666", Target: "t", Mode: "safe", Status: "completed"}
	if err := st.CreateScan(res); err != nil {
		t.Fatal(err)
	}

	sink := &Sink{Store: st, ScanID: res.ID}
	mk := func(module string) *core.Candidate {
		return &core.Candidate{
			Module: module, Title: "Reflected XSS in /search", Kind: "xss-reflect:q",
			Asset: "/search", URL: "http://x.test/search?q=%3Cscript%3E",
			Baseline:      &core.Probe{Status: 200, Body: "<html>clean page</html>"},
			Payload:       &core.Probe{Status: 200, Body: "<html>clean page<script>zq</script></html>"},
			Deterministic: true,
		}
	}
	if err := sink.AddFinding(context.Background(), mcFor(), mk("xss")); err != nil {
		t.Fatal(err)
	}
	if err := sink.AddFinding(context.Background(), mcFor(), mk("dom_xss")); err != nil {
		t.Fatal(err)
	}

	fs, err := st.ListFindings(res.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 1 {
		t.Fatalf("findings = %d, want 1 (cross-module dedupe)", len(fs))
	}
	if len(fs[0].EvidenceRows) < 4 {
		t.Fatalf("merged evidence rows = %d, want >= 4 (both modules' evidence)", len(fs[0].EvidenceRows))
	}
	hasRoot := false
	for _, tag := range fs[0].Tags {
		if strings.HasPrefix(tag, "root:") {
			hasRoot = true
		}
	}
	if !hasRoot {
		t.Fatalf("root-cause hint tag missing: %v", fs[0].Tags)
	}

	// different classes on the same asset stay separate findings
	other := mk("xss")
	other.Kind = "sqli-error:q"
	if err := sink.AddFinding(context.Background(), mcFor(), other); err != nil {
		t.Fatal(err)
	}
	if fs, _ = st.ListFindings(res.ID); len(fs) != 2 {
		t.Fatalf("different class must stay separate: findings = %d, want 2", len(fs))
	}
}

// TestDifferentialProbe (v4 B2): the probe enforces the single-mutation
// invariant, evaluates the reflection oracle, and tags re-derived baselines.
func TestDifferentialProbe(t *testing.T) {
	var sends int
	base := &core.SurfaceRequest{
		Method: "GET", URL: "http://x.test/search?q=hello",
	}
	p := &DifferentialProbe{
		Base: base,
		Send: func(_ context.Context, req *core.SurfaceRequest) (*core.Probe, error) {
			sends++
			if strings.Contains(req.URL, "zqmarker") {
				return &core.Probe{Status: 200, Body: "<html>search results zqmarker here</html>"}, nil
			}
			return &core.Probe{Status: 200, Body: "<html>search results for hello</html>"}, nil
		},
		RefetchBase: func(_ context.Context) (*core.Probe, error) {
			// independent control: DISAGREES with the module's first fetch
			return &core.Probe{Status: 200, Body: "<html>fresh baseline page</html>"}, nil
		},
		Mutations: []core.Mutation{
			{Surface: core.SurfaceQuery, Key: "q", Value: "zqmarker"},
			// invariant violation on purpose: mutating a header AND carrying
			// a different query would be two surfaces; instead use a valid one
			{Surface: core.SurfaceQuery, Key: "sort", Value: "desc"}, // no such param: Inject still sets it (single surface, valid)
		},
		Oracle: OracleReflection,
		Marker: "zqmarker",
	}
	results, baseline, err := p.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 2 {
		t.Fatalf("results = %d, want 2", len(results))
	}
	if !results[0].Hit || !strings.Contains(results[0].Signal, "reflected") {
		t.Fatalf("marker mutation must hit: %+v", results[0])
	}
	if results[1].Hit {
		t.Fatalf("non-reflected mutation must not hit: %+v", results[1])
	}
	if !results[0].Rederived {
		t.Fatal("disagreeing baseline must be re-derived and tagged")
	}
	// sends via Send: 1 baseline + 2 mutations (RefetchBase is a separate hook)
	if sends != 3 {
		t.Fatalf("sends = %d, want 3", sends)
	}
	if baseline == nil || !strings.Contains(baseline.Body, "fresh baseline") {
		t.Fatalf("Run must return the re-derived baseline, got %+v", baseline)
	}

	cand := p.CandidateFor(results[0], baseline, "Reflected XSS", core.SevHigh, "desc", "fix")
	if cand.Baseline != baseline || cand.Payload != results[0].Payload {
		t.Fatal("candidate must carry the probe's proof material")
	}
	found := map[string]bool{}
	for _, tag := range cand.Tags {
		found[tag] = true
	}
	if !found["oracle:reflection"] || !found["surface:query"] || !found["baseline-rederived"] {
		t.Fatalf("oracle/surface/rederived tags missing: %v", cand.Tags)
	}
	if !strings.Contains(strings.Join(cand.Reasoning, "\n"), "single query mutation") {
		t.Fatalf("reasoning must record the differential trace: %v", cand.Reasoning)
	}
}

// TestRecallModeSurfacesSoft404 (v4 C, H-07/H-17): in paranoid recall mode
// a soft-404 candidate surfaces as a filtered finding with its reason
// instead of being dropped, and the kill counters record every decline.
func TestRecallModeSurfacesSoft404(t *testing.T) {
	page := "<html><body><h1>Not Found</h1><p>Sorry, that page does not exist</p></body></html>"
	cand := &core.Candidate{
		Title: "Maybe exposed file", Kind: "exposed-file", Asset: "/backup.sql",
		Baseline: &core.Probe{Status: 200, Body: page},
		Payload:  &core.Probe{Status: 200, Body: page},
	}
	mc := mcFor()

	// default mode: suppressed, counted
	sinkDefault := &Sink{}
	_, sup, _, err := sinkDefault.verify(context.Background(), mc, func() *core.Candidate { c := *cand; return &c }())
	if err != nil || !sup {
		t.Fatalf("default mode must suppress, sup=%v err=%v", sup, err)
	}
	if k := sinkDefault.KillCounters()["soft-404"]; k != 1 {
		t.Fatalf("soft-404 kill counter = %d, want 1", k)
	}

	// recall mode: surfaced as filtered with the honest reason
	sinkRecall := &Sink{RecallMode: true}
	f, sup2, _, err := sinkRecall.verify(context.Background(), mc, func() *core.Candidate { c := *cand; return &c }())
	if err != nil || sup2 {
		t.Fatalf("recall mode must surface, sup=%v err=%v", sup2, err)
	}
	if f == nil || f.Verdict != core.VerdictFiltered {
		t.Fatalf("recall verdict = %v, want filtered", verdictOf(f))
	}
	if k := sinkRecall.KillCounters()["soft-404"]; k != 1 {
		t.Fatalf("recall mode still counts the decline: %d", k)
	}
	foundReason := false
	for _, ev := range f.Evidence {
		if ev.Kind == "confidence" && strings.Contains(ev.Content, "recall mode") {
			foundReason = true
		}
	}
	if !foundReason {
		t.Fatalf("filtered finding must carry the recall-mode reason")
	}
}

// TestKillCountersWaterfall (v4 C, H-16): every stage records; the snapshot
// is a copy (mutating it cannot corrupt the sink).
func TestKillCountersWaterfall(t *testing.T) {
	sink := &Sink{}
	page := "<html>Not Found page</html>"
	cand := &core.Candidate{
		Title: "t", Kind: "exposed-file", Asset: "/x",
		Baseline: &core.Probe{Status: 200, Body: page},
		Payload:  &core.Probe{Status: 200, Body: page},
	}
	_, _, _, _ = sink.verify(context.Background(), mcFor(), cand)
	_, _, _, _ = sink.verify(context.Background(), mcFor(), cand)
	kills := sink.KillCounters()
	if kills["soft-404"] != 2 {
		t.Fatalf("soft-404 = %d, want 2", kills["soft-404"])
	}
	kills["soft-404"] = 99 // mutate the copy
	if again := sink.KillCounters()["soft-404"]; again != 2 {
		t.Fatalf("snapshot must be a copy, got %d", again)
	}
}
