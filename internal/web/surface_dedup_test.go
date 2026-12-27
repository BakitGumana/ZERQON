package web

// Surface duplicate-collapse tests (Phase 5.3 fix): rows sharing the
// module-independent identity (url + title) render once, earliest wins —
// data written before the stable-module fix displays correctly.

import (
	"testing"

	"github.com/IloveSinigang666/zerqon/internal/evidence"
)

func TestSurfaceDedupCollapsesCrossIntentDuplicates(t *testing.T) {
	findings := []evidence.Finding{
		{ID: "old", Module: "v2-worker-aaaa", Title: "Service URL exposed", URL: "https://t.example/x.js",
			Fingerprint: evidence.Fingerprint("v2-worker-aaaa", "https://t.example/x.js", "Service URL exposed")},
		{ID: "new1", Module: "v2-worker-bbbb", Title: "Service URL exposed", URL: "https://t.example/x.js",
			Fingerprint: evidence.Fingerprint("v2-worker-bbbb", "https://t.example/x.js", "Service URL exposed")},
		{ID: "new2", Module: "v2-worker-cccc", Title: "Service URL exposed", URL: "https://t.example/x.js",
			Fingerprint: evidence.Fingerprint("v2-worker-cccc", "https://t.example/x.js", "Service URL exposed")},
		{ID: "distinct", Module: "v2-worker-aaaa", Title: "Different finding", URL: "https://t.example/y",
			Fingerprint: evidence.Fingerprint("v2-worker-aaaa", "https://t.example/y", "Different finding")},
	}
	out := dedupByFingerprint(findings)
	if len(out) != 2 {
		t.Fatalf("dedup = %d rows, want 2 (one per distinct finding)", len(out))
	}
	if out[0].ID != "old" {
		t.Fatalf("earliest row must win: %+v", out[0])
	}
	// A row without identity (empty url AND title) is never dropped.
	out = dedupByFingerprint([]evidence.Finding{{ID: "anon"}, {ID: "anon2"}})
	if len(out) != 2 {
		t.Fatalf("identity-less rows must survive: %d", len(out))
	}
}
