package vuln

// v4 E1 (register partial-7 "cors_csp"): CSP gap analysis tests - a present
// policy is not automatically a working policy.

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func cspFindings(rec *recorder) map[string]bool {
	out := map[string]bool{}
	for _, f := range rec.all() {
		for _, tag := range f.Tags {
			_ = tag
		}
		for _, ev := range f.Evidence {
			if ev.Kind == "request" && ev.Metadata != nil {
				if k := ev.Metadata["kind"]; k != "" && len(k) > 8 && k[:8] == "csp-gap:" {
					out[k[8:]] = true
				}
			}
		}
	}
	return out
}

func TestCSPGapsUnsafeInline(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Content-Security-Policy", "default-src 'self' 'unsafe-inline'; img-src *")
		_, _ = w.Write([]byte("<html><body>page</body></html>"))
	}))
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	if err := (Headers{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	gaps := cspFindings(rec)
	if !gaps["unsafe-inline"] {
		t.Fatalf("unsafe-inline gap missing: %v", gaps)
	}
	// img-src * and default-src present: no no-script-src gap
	if gaps["no-script-src"] {
		t.Fatal("script-src is covered via default-src - no gap expected")
	}
	// framing: XFO absent in this fixture, so the framing gap fires too
	if !gaps["no-frame-ancestors"] {
		t.Fatal("no frame-ancestors + no XFO = framing gap expected")
	}
}

func TestCSPGapsUnsafeEvalAndMissingScriptSrc(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Content-Security-Policy", "img-src 'self'; object-src 'none'; frame-ancestors 'none'")
		_, _ = w.Write([]byte("<html><body>page</body></html>"))
	}))
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	if err := (Headers{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	gaps := cspFindings(rec)
	if !gaps["no-script-src"] {
		t.Fatalf("no-script-src gap missing: %v", gaps)
	}
	if gaps["unsafe-inline"] || gaps["unsafe-eval"] {
		t.Fatalf("no unsafe directives present: %v", gaps)
	}
	// frame-ancestors 'none' present: framing gap must NOT fire
	if gaps["no-frame-ancestors"] {
		t.Fatal("frame-ancestors present - framing gap must not fire")
	}
}

func TestCSPGapsUnsafeEvalOnly(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Content-Security-Policy", "script-src 'self' 'unsafe-eval'")
		_, _ = w.Write([]byte("<html><body>page</body></html>"))
	}))
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	if err := (Headers{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	gaps := cspFindings(rec)
	if !gaps["unsafe-eval"] {
		t.Fatalf("unsafe-eval gap missing: %v", gaps)
	}
	if gaps["unsafe-inline"] {
		t.Fatal("unsafe-inline not in policy - must not fire")
	}
}

// strict policy: no gaps at all
func TestCSPGapsStrictPolicyClean(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'nonce-abc'; frame-ancestors 'none'")
		w.Header().Set("X-Frame-Options", "DENY")
		_, _ = w.Write([]byte("<html><body>page</body></html>"))
	}))
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	if err := (Headers{}).Run(context.Background(), mc); err != nil {
		t.Fatal(err)
	}
	gaps := cspFindings(rec)
	if len(gaps) != 0 {
		t.Fatalf("strict policy must have no gaps, got %v", gaps)
	}
}

// silence: cspGaps is deterministic - same policy, no requests
func TestCSPGapFunctionDirect(t *testing.T) {
	gaps := cspGaps("default-src 'self' 'unsafe-inline'", true)
	for _, g := range gaps {
		if g.id == "no-frame-ancestors" {
			t.Fatal("xfoPresent must suppress the framing gap")
		}
	}
}
