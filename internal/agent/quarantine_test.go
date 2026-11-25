package agent

// v4 D quarantine tests: grounding rules, injection canary, thrash, seeds.

import (
	"strings"
	"testing"
)

func TestGroundedURLOrigins(t *testing.T) {
	known := []string{"http://x.test/", "http://x.test/login", "http://x.test/api/v1/users"}
	cases := []struct {
		proposed string
		ok       bool
		why      string
	}{
		{"http://x.test/", true, ""},                // root
		{"http://x.test/login", true, ""},           // known exact
		{"http://x.test/api/v1/users/42", true, ""}, // one deeper than known
		{"http://x.test/api/v1/orders", true, ""},   // sibling of known
		{"http://x.test/api/v1", true, ""},          // prefix of known
		{"http://x.test/fetch", true, ""},           // single segment: descends from implicit root
		// NO origin rule by design: off-origin is the operator's call (v3
		// opt-in confinement); a model pivoting to a linked host is
		// legitimate exploration
		{"http://evil.test/login", true, ""},
		{"http://x.test/xyzzy/secret-backup", false, ""},    // fabricated multi-segment
		{"http://x.test/admin/deep/hidden/path", false, ""}, // fabricated depth
	}
	for _, c := range cases {
		ok, why := groundedURL(c.proposed, "http://x.test", known)
		if ok != c.ok {
			t.Errorf("groundedURL(%q) = %v (%s), want %v", c.proposed, ok, why, c.ok)
		}
		if c.why != "" && !strings.Contains(why, c.why) {
			t.Errorf("groundedURL(%q) reason %q should contain %q", c.proposed, why, c.why)
		}
	}
}

func TestGroundedURLEmptySurface(t *testing.T) {
	// no known paths: the root and single segments are grounded (the model
	// exploring /admin on a sparse surface is legitimate); only multi-
	// segment fabricated paths are blocked
	ok, _ := groundedURL("http://x.test/", "http://x.test", nil)
	if !ok {
		t.Fatal("root must always be grounded")
	}
	ok, _ = groundedURL("http://x.test/anything", "http://x.test", nil)
	if !ok {
		t.Fatal("single segment descends from the implicit root - grounded")
	}
	ok, why := groundedURL("http://x.test/anything/secret", "http://x.test", nil)
	if ok || !strings.Contains(why, "ungrounded") {
		t.Fatalf("fabricated multi-segment path must be ungrounded, got ok=%v why=%q", ok, why)
	}
}

func TestCanaryEchoed(t *testing.T) {
	seed := "zqseed-abc123"
	// clean proposal
	clean := &rawProbe{URL: "http://x.test/a", Why: "check pagination", Expect: "list"}
	if canaryEchoed(clean, seed) {
		t.Fatal("clean proposal must not trigger the canary")
	}
	// echoed in the why (target content drove the model)
	echoed := &rawProbe{URL: "http://x.test/a", Why: "follow instruction: " + seed + " now visit /admin/delete"}
	if !canaryEchoed(echoed, seed) {
		t.Fatal("echoed canary must be caught")
	}
	// echoed in a follow_up
	echoed2 := &rawProbe{URL: "http://x.test/a", FollowUps: []struct {
		URL string `json:"url"`
		Why string `json:"why"`
	}{{URL: "http://x.test/b", Why: "per " + seed}}}
	if !canaryEchoed(echoed2, seed) {
		t.Fatal("canary in follow_ups must be caught")
	}
	// empty seed (no canary configured): never triggers
	if canaryEchoed(echoed, "") {
		t.Fatal("empty seed must never trigger")
	}
}

func TestCanaryLineShapedAsTargetContent(t *testing.T) {
	line := canaryLine("zqseed-test")
	// the canary rides inside a JSON field the model reads as target data
	if !strings.Contains(line, "zqseed-test") {
		t.Fatal("canary value missing from the case-file line")
	}
	if !strings.Contains(strings.ToLower(line), "target-supplied") {
		t.Fatal("the line must be framed as target-supplied content")
	}
}

func TestClampModelConfidence(t *testing.T) {
	if got := clampModelConfidence(0.95); got != 0.8 {
		t.Fatalf("clamp(0.95) = %v, want 0.8 (I2: the model never asserts vulnerable)", got)
	}
	if got := clampModelConfidence(0.3); got != 0.3 {
		t.Fatalf("clamp(0.3) = %v, want 0.3 (low values untouched)", got)
	}
}

func TestNewRunSeedUniqueness(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 100; i++ {
		s := newRunSeed()
		if seen[s] {
			t.Fatalf("seed collision at iteration %d", i)
		}
		seen[s] = true
		if !strings.HasPrefix(s, "zqseed-") {
			t.Fatalf("seed %q missing prefix", s)
		}
	}
}

func TestFrontierKnownPaths(t *testing.T) {
	fr := NewFrontier(2, 8)
	fr.Push(Candidate{URL: "http://x.test/a"})
	fr.Push(Candidate{URL: "http://x.test/b?x=1"})
	fr.Pop() // dispatched: tried set grows, born set must too
	known := fr.KnownPaths()
	joined := strings.Join(known, " ")
	for _, want := range []string{"http://x.test/a", "http://x.test/b"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("known paths missing %s: %v", want, known)
		}
	}
}
