package report

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/BakitGumana/zerqon/internal/core"
	"github.com/BakitGumana/zerqon/internal/redact"
)

func TestRenderProfileMasksEveryFormat(t *testing.T) {
	st := seed(t)
	if err := st.AddFinding(&core.Finding{
		ID: "sec-1", ScanID: "scan-1", Title: "Config exposed on db01.corp.local", Severity: core.SevHigh,
		Verdict: core.VerdictVulnerable, Confidence: 0.9, Module: "exposure", Fingerprint: "sec-1",
		Description: "The file returns credentials.",
		Evidence:    []core.Evidence{{Kind: "response", Content: `{"db_password":"Sup3rS3cret!","key":"AKIAIOSFODNN7EXAMPLE"}`}},
	}); err != nil {
		t.Fatal(err)
	}
	d, err := Build(st, "scan-1")
	if err != nil {
		t.Fatal(err)
	}
	for _, profile := range []redact.Profile{redact.ProfileClient, redact.ProfilePublic} {
		for _, format := range []string{"html", "json", "markdown", "sarif", "docx"} {
			out, hits, err := RenderProfile(d, format, profile)
			if err != nil {
				t.Fatalf("%s/%s: %v", profile, format, err)
			}
			if len(hits) > 0 {
				t.Errorf("%s/%s: survived masking: %v", profile, format, hits)
			}
			leaks := []string{"Sup3rS3cret!", "AKIAIOSFODNN7EXAMPLE", "db01.corp.local"}
			if profile == redact.ProfilePublic {
				leaks = append(leaks, targetHost(d))
			}
			for _, leak := range leaks {
				if strings.Contains(string(out), leak) {
					t.Errorf("%s/%s leaked %q", profile, format, leak)
				}
			}
			if (format == "json" || format == "sarif") && !json.Valid(out) {
				t.Errorf("%s/%s is not valid JSON", profile, format)
			}
		}
	}
	// The source data is untouched, and the internal profile changes nothing.
	plain, err := Render(d, "json")
	if err != nil {
		t.Fatal(err)
	}
	internal, _, err := RenderProfile(d, "json", redact.ProfileInternal)
	if err != nil || string(internal) != string(plain) || !strings.Contains(string(plain), "AKIAIOSFODNN7EXAMPLE") {
		t.Fatalf("the internal profile must be the plain report (err=%v)", err)
	}
}
