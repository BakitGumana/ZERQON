package recon

// JS bundle selection regression: JSList() comes from a Go map, so its
// iteration order is RANDOMIZED per call — truncating that list made every
// run analyze a different random sample of the site's bundles: the same
// scan found an exposed API key once and then "lost" it on the re-run
// (seen live on 8338logistics.delivery: analyst run #1 reported the
// hardcoded Google key, analyst run #2 — same target, same cookie — did
// not). prioritizeJS must be deterministic, deduped, and put app code
// before vendor plumbing.

import (
	"reflect"
	"strings"
	"testing"

	"github.com/IloveSinigang666/roastmywebsite/internal/core"
)

func TestPrioritizeJSDeterministicAndVendorLast(t *testing.T) {
	// a Next.js-shaped bundle set: route chunks + framework plumbing,
	// deliberately NOT in the order they would be discovered
	in := []string{
		"/_next/static/chunks/4ecc2908e5d60af1.js", // the chunk with the key
		"/_next/static/chunks/framework-2ba3c.js",
		"/_next/static/chunks/app/page-b7f1.js",
		"/_next/static/chunks/webpack-8f1a.js",
		"/_next/static/chunks/polyfills-4231.js",
		"/_next/static/chunks/main-app-99c0.js",
		"/_next/static/chunks/vendors-xy7.js",
		"/_next/static/chunks/4ecc2908e5d60af1.js", // duplicate
	}

	first := core.PrioritizeJS(in)
	// determinism: 200 map-iteration orders must all converge to the same list
	for i := 0; i < 200; i++ {
		if got := core.PrioritizeJS(in); !reflect.DeepEqual(got, first) {
			t.Fatalf("PrioritizeJS is not deterministic:\n got  %v\n want %v", got, first)
		}
	}
	// dedupe
	for _, f := range first {
		n := 0
		for _, g := range first {
			if g == f {
				n++
			}
		}
		if n != 1 {
			t.Fatalf("duplicate survived: %s", f)
		}
	}
	// vendor plumbing sorts after app code: once a vendor chunk appears,
	// EVERY following bundle must be vendor (contiguous suffix)
	vendorStarted := false
	for i, f := range first {
		isVendor := strings.Contains(f, "framework") || strings.Contains(f, "polyfills") ||
			strings.Contains(f, "vendors") || strings.Contains(f, "webpack")
		if isVendor {
			vendorStarted = true
		}
		if !isVendor && vendorStarted {
			t.Errorf("app-code chunk %q ranked after the vendor block started: %v", f, first)
			break
		}
		_ = i
	}
	// the chunk that carried the key must always be analyzed within the
	// default budget: app-code bundles sort first, and 60 >= app-code count
	files := core.PrioritizeJS(in)
	if max := 60; len(files) > max {
		files = files[:max]
	}
	found := false
	for _, f := range files {
		if f == "/_next/static/chunks/4ecc2908e5d60af1.js" {
			found = true
		}
	}
	if !found {
		t.Errorf("the key-carrying chunk was cut from the analysis set: %v", files)
	}
}
