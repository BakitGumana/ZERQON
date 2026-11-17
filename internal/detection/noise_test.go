package detection

import (
	"fmt"
	"testing"

	"github.com/IloveSinigang666/roastmywebsite/internal/core"
)

// noiseMC builds a module context carrying a brain profile: a target whose
// pages contain a rotating nonce (the noise the pipeline must see through).
func noiseMC(nonce string, variance float64) *core.ModuleContext {
	settings := core.DefaultSettings()
	settings.VerifyRounds = 0 // unit test: no re-send round machinery
	mc := &core.ModuleContext{Settings: &settings, Module: "test"}
	shared := core.NewScanShared()
	shared.SetBrain(&core.TargetModel{
		Target: "https://t",
		Noise:  core.NoiseProfile{BodyVariance: variance, DynamicTokens: []string{nonce}},
	})
	mc.Shared = shared
	return mc
}

var _ = fmt.Sprintf // keep fmt for the page builder below

// page returns a product page whose only difference is a rotating view
// counter (5 digits — deliberately NOT caught by the generic volatile
// patterns, which mask 7+-digit runs, so the test exercises the brain's
// measured-tokens path, not the static regexes).
func page(nonce string) string {
	return fmt.Sprintf("<html><body><h1>Product</h1><p class=views>viewed %s times</p><p>Great product, buy it</p></body></html>", nonce)
}

// TestNoiseAwareSuppression pins the Slice-2 false-positive kill: a payload
// that differs from the baseline ONLY by the target's own rotating token
// must be suppressed when the brain profiled the target — and (control)
// must have passed through on a target without a profile.
func TestNoiseAwareSuppression(t *testing.T) {
	// without brain: the naive comparison sees different bodies -> finding
	mcPlain := &core.ModuleContext{Settings: func() *core.ScanSettings { s := core.DefaultSettings(); s.VerifyRounds = 0; return &s }(), Module: "test"}
	sinkPlain := &Sink{}
	_, suppressed, _, err := sinkPlain.verify(nil, mcPlain, &core.Candidate{
		Title: "noise FP", Kind: "x", Asset: "/a",
		Baseline: &core.Probe{Status: 200, Body: page("18412")},
		Payload:  &core.Probe{Status: 200, Body: page("39177")},
	})
	if err != nil {
		t.Fatal(err)
	}
	if suppressed {
		t.Fatal("control failed: without a brain profile the churn looks like signal (this is the old FP)")
	}

	// with brain: the same pair is suppressed as noise (both sides of the
	// churn are masked — the symmetric difference)
	mc := noiseMC("", 0.12)
	if s := mc.Shared.Brain(); s != nil {
		s.Noise.DynamicTokens = []string{"18412", "39177"}
	}
	sink := &Sink{}
	_, suppressed, reason, err := sink.verify(nil, mc, &core.Candidate{
		Title: "noise FP", Kind: "x", Asset: "/a",
		Baseline: &core.Probe{Status: 200, Body: page("18412")},
		Payload:  &core.Probe{Status: 200, Body: page("39177")},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !suppressed {
		t.Fatal("payload differing only by the target's measured churn was NOT suppressed")
	}
	if reason == "" {
		t.Fatal("suppression must record a reason")
	}
}

// TestRealSignalSurvivesNoise: a payload that differs by real content
// (not just the rotating token) must STILL become a finding on the same
// noisy target — the noise awareness cannot silence true positives.
func TestRealSignalSurvivesNoise(t *testing.T) {
	mc := noiseMC("", 0.12)
	if s := mc.Shared.Brain(); s != nil {
		s.Noise.DynamicTokens = []string{"18412", "39177"}
	}
	sink := &Sink{}
	base := page("18412")
	payload := "<html><body><h1>500 Internal Server Error</h1><pre>admin credentials dump: root:toor</pre><p class=extra>secret data exfiltrated</p></body></html>"
	f, suppressed, _, err := sink.verify(nil, mc, &core.Candidate{
		Title: "real finding", Kind: "x", Asset: "/a",
		Baseline: &core.Probe{Status: 200, Body: base},
		Payload:  &core.Probe{Status: 200, Body: payload},
	})
	if err != nil {
		t.Fatal(err)
	}
	if suppressed {
		t.Fatal("real content change was suppressed as noise")
	}
	if f == nil || f.Verdict == core.VerdictInconclusive {
		t.Fatalf("expected a finding, got %v (confidence %.2f)", f, confOf(f))
	}
}

// TestNoiseThresholdsSlide checks the threshold math direction.
func TestNoiseThresholdsSlide(t *testing.T) {
	fp, repro := NoiseThresholds(0)
	if fp != 0.95 || repro != 0.90 {
		t.Fatalf("zero variance must keep defaults, got %.2f/%.2f", fp, repro)
	}
	fp2, repro2 := NoiseThresholds(0.3)
	if fp2 >= fp || repro2 >= repro {
		t.Fatalf("thresholds must slide DOWN with noise: %.2f/%.2f vs %.2f/%.2f", fp2, repro2, fp, repro)
	}
	fp3, _ := NoiseThresholds(0.9)
	if fp3 < 0.60 {
		t.Fatalf("floor must hold: %.2f", fp3)
	}
}

func confOf(f *core.Finding) float64 {
	if f == nil {
		return 0
	}
	return f.Confidence
}
