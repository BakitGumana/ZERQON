package detection

// TestBare403Disambiguation (audit P2): a 403 without a WAF product
// signature is NOT reported as "waf-blocked" — the reason distinguishes
// target-wide behavior, access-control boundaries and unknowns, and the
// verdict stays filtered (a bare 403 is never proof).

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/IloveSinigang666/roastmywebsite/internal/core"
)

func TestBare403Disambiguation(t *testing.T) {
	sink := &Sink{VerifyRounds: 0}
	mc := mcFor()

	// baseline 200, payload 403 (no signature): access-control boundary
	cand := &core.Candidate{
		Title: "IDOR probe", Kind: "idor", Asset: "/items",
		Baseline: &core.Probe{Status: 200, Body: "items page"},
		Payload:  &core.Probe{Status: 403, Body: "forbidden"},
	}
	_, _, reason, err := sink.verify(context.Background(), mc, cand)
	if err != nil {
		t.Fatal(err)
	}
	if reason == "waf-blocked" {
		t.Errorf("bare 403 must not be reported as waf-blocked; reason: %s", reason)
	}
	if !strings.Contains(reason, "access-control") {
		t.Errorf("200-baseline 403 should be called an access-control response: %s", reason)
	}

	// baseline also 403: target-wide behavior, no filter signal
	// (distinct bodies so soft-404 similarity doesn't fire first)
	cand.Baseline = &core.Probe{Status: 403, Body: "forbidden: policy denies all scanners"}
	cand.Payload = &core.Probe{Status: 403, Body: "forbidden: payload rejected"}
	_, _, reason, err = sink.verify(context.Background(), mc, cand)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(reason, "target-wide") {
		t.Errorf("matching 403 baseline should be called target-wide: %s", reason)
	}

	// no baseline: unknown, still not waf-blocked
	cand.Baseline = nil
	_, _, reason, err = sink.verify(context.Background(), mc, cand)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(reason, "no baseline") {
		t.Errorf("baseline-less 403 should say it cannot disambiguate: %s", reason)
	}

	// a SIGNED waf block is still waf-blocked
	cand.Baseline = &core.Probe{Status: 200, Body: "items"}
	cand.Payload = &core.Probe{
		Status:  403,
		Headers: http.Header{"Server": []string{"cloudflare"}, "Cf-Ray": []string{"x"}},
		Body:    "Attention Required! | Cloudflare",
	}
	_, _, reason, err = sink.verify(context.Background(), mc, cand)
	if err != nil {
		t.Fatal(err)
	}
	if reason != "waf-blocked" {
		t.Errorf("signed WAF block must stay waf-blocked, got: %s", reason)
	}
}
