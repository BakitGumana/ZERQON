package detection

// Performance benchmarks (Session 5): the pipeline and the chaining
// engine are on every scan's hot path. If a change makes verification or
// correlation meaningfully slower, these show it.
//
//	go test ./internal/detection/ -bench . -benchmem

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/IloveSinigang666/roastmywebsite/internal/core"
)

func benchCandidate(body string) *core.Candidate {
	return &core.Candidate{
		Title: "bench finding", Kind: "sqli-bool", Asset: "/items", Prior: 0.85,
		Baseline: &core.Probe{Status: 200, Body: "<html><body><ul><li>Item 1</li><li>Item 2</li></ul></body></html>"},
		Payload:  &core.Probe{Status: 200, Body: body},
		Resend: func(ctx context.Context) (*core.Probe, error) {
			return &core.Probe{Status: 200, Body: body}, nil
		},
	}
}

func BenchmarkSinkVerifyVulnerable(b *testing.B) {
	sink := &Sink{VerifyRounds: 2}
	mc := mcFor()
	ctx := context.Background()
	cand := benchCandidate("<html><body><div>error: query failed</div></body></html>")
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, _, _, err := sink.verify(ctx, mc, cand); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSinkVerifyWAFFiltered(b *testing.B) {
	sink := &Sink{VerifyRounds: 2}
	mc := mcFor()
	ctx := context.Background()
	h := http.Header{}
	h.Set("Server", "cloudflare")
	h.Set("Cf-Ray", "x")
	cand := benchCandidate("Attention Required! | Cloudflare")
	cand.Payload.Headers = h
	cand.Payload.Status = 403
	cand.Resend = nil // filtered path: no resends
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, _, _, err := sink.verify(ctx, mc, cand); err != nil {
			b.Fatal(err)
		}
	}
}

func benchFindings(n int) []core.Finding {
	fs := make([]core.Finding, n)
	for i := 0; i < n; i++ {
		verdict := core.VerdictVulnerable
		if i%5 == 0 {
			verdict = core.VerdictSuspected
		}
		fs[i] = core.Finding{
			ID:          fmt.Sprintf("f%04d", i),
			Module:      []string{"idor", "headers", "cors", "cve", "xss"}[i%5],
			Title:       fmt.Sprintf("finding %d", i),
			Severity:    core.SevMedium,
			Verdict:     verdict,
			Confidence:  0.8,
			Asset:       fmt.Sprintf("/p%d", i),
			Fingerprint: fmt.Sprintf("fp%04d", i),
		}
	}
	return fs
}

func BenchmarkChainFindings100(b *testing.B) {
	in := ChainInput{Findings: benchFindings(100), Requests: 500}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = ChainFindings(in)
	}
}

func BenchmarkChainFindings500(b *testing.B) {
	in := ChainInput{Findings: benchFindings(500), Requests: 5000}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = ChainFindings(in)
	}
}

func BenchmarkSimilarityLargeBody(b *testing.B) {
	para := "<p>content block with some text that repeats over and over</p>"
	a := "<html><body>" + strings.Repeat(para, 500) + "</body></html>" // ~30 KB
	bod := "<html><body>" + strings.Repeat(para, 500) + "<div>injected marker</div></body></html>"
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = Similarity(Normalize(a), Normalize(bod))
	}
}

func BenchmarkSemanticNormalize(b *testing.B) {
	para := "<p>content <span class=x>block</span> token=abc123 ts=2026-01-01T00:00:00Z</p>"
	body := "<html><body>" + strings.Repeat(para, 500) + "</body></html>"
	dyn := []string{"abc123", "2026-01-01T00:00:00Z"}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = SemanticNormalize(body, dyn)
	}
}
