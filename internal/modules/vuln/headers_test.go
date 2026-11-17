package vuln

import (
	"testing"

	"github.com/IloveSinigang666/roastmywebsite/internal/core"
)

func TestHeadersMissingAndCookies(t *testing.T) {
	ts := plainServer(t, func(w testWriter) {
		w.Header("Set-Cookie", "session=abc123; Path=/")
		w.Body("<html>hello</html>")
	})
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	if err := (Headers{}).Run(context1(), mc); err != nil {
		t.Fatal(err)
	}
	got := rec.all()
	titles := map[string]bool{}
	for _, f := range got {
		titles[f.Title] = true
		if f.Verdict != core.VerdictVulnerable {
			t.Errorf("deterministic finding should be vulnerable: %s = %s", f.Title, f.Verdict)
		}
	}
	for _, want := range []string{
		"Content-Security-Policy missing",
		"X-Frame-Options missing",
	} {
		if !titles[want] {
			t.Errorf("expected finding %q, got %v", want, titles)
		}
	}
	// session-cookie flags belong to the session module (one finding with
	// deeper reasoning), never duplicated here as three
	for _, dupe := range []string{
		"Cookie session missing secure",
		"Cookie session missing httponly",
		"Cookie session missing samesite",
	} {
		if titles[dupe] {
			t.Errorf("headers must not duplicate session-cookie findings: %q", dupe)
		}
	}
	// the session module DOES report the flags, once
	if err := (Session{}).Run(context1(), mc); err != nil {
		t.Fatal(err)
	}
	var flags bool
	for _, f := range rec.all() {
		if f.Title == "Session cookie session missing security flags" {
			flags = true
		}
	}
	if !flags {
		t.Error("session module must report the missing flags via its own finding")
	}
	// HSTS check is https-only and target is http → must be absent
	if titles["Strict-Transport-Security missing"] {
		t.Error("HSTS finding must be skipped for http targets")
	}
}

func TestCVEVersionDisclosure(t *testing.T) {
	ts := plainServer(t, func(w testWriter) {
		w.Header("Server", "PHP/5.4.45")
		w.Body("<html>old server</html>")
	})
	defer ts.Close()

	mc, rec := vulnHarness(t, ts.URL)
	if err := (CVE{}).Run(context1(), mc); err != nil {
		t.Fatal(err)
	}
	got := rec.all()
	if len(got) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(got))
	}
	if got[0].Severity != core.SevHigh {
		t.Errorf("PHP 5.x is KEV-flagged (CVE-2019-11043 RCE) and should be high, got %s", got[0].Severity)
	}
}
